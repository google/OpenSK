// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use alloc::string::String;
use alloc::vec::Vec;

use opensk::api::fingerprint::{
    Ctap2EnrollFeedback, Fingerprint, FingerprintCheckError, FingerprintKind, helper,
};
use opensk::ctap::fingerprint::TemplateInfo;
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use wasefire::error::{Code, Space};
use wasefire::fingerprint::matcher::{
    Enroll, EnrollProgress, Identify, IdentifyResult, delete_template, list_templates,
};
use wasefire::timer::Timeout;
use wasefire::{Error, scheduling};

use crate::env::persist::Store;

pub(crate) fn init() -> Impl {
    Impl {
        state: State::Idle,
        store: Store,
    }
}

pub(crate) struct Impl {
    state: State,
    /// The enrollments, i.e. the template IDs and friendly names of the enrolled fingers.
    store: Store,
}

#[derive(Default)]
enum State {
    #[default]
    Idle,
    Enroll(EnrollState),
    Identify(IdentifyState),
}

struct EnrollState {
    enroll: Enroll,
    detected: usize,
}

struct IdentifyState {
    identify: Option<Identify>,
}

impl Impl {
    fn ensure_idle(&self) -> CtapResult<()> {
        match self.state {
            State::Idle => Ok(()),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
        }
    }

    fn take_enroll(&mut self) -> Option<EnrollState> {
        wasefire_common::take_if(&mut self.state, |x| match x {
            State::Enroll(x) => Ok(x),
            x => Err(x),
        })
    }

    fn take_identify(&mut self) -> Option<IdentifyState> {
        wasefire_common::take_if(&mut self.state, |x| match x {
            State::Identify(x) => Ok(x),
            x => Err(x),
        })
    }
}

impl Fingerprint for Impl {
    fn init(&mut self) -> CtapResult<()> {
        // The sensor can hold a template that was never enrolled, for example when the
        // authenticator loses power after the last enrollment sample, or when the enrollment is
        // cancelled after the sensor finished it. Such a template is not listed by
        // enumerateEnrollments and removeEnrollment can't delete it, so delete it here.
        for template in list_templates().map_err(convert)?.iter() {
            if !helper::is_template_enrolled(&mut self.store, template)? {
                delete_template(Some(template)).map_err(convert)?;
            }
        }
        Ok(())
    }

    fn list_enrollments(&mut self) -> CtapResult<Vec<TemplateInfo>> {
        helper::list_templates(&mut self.store)
    }

    fn set_friendly_name(&mut self, template_id: &[u8], friendly_name: String) -> CtapResult<()> {
        helper::set_friendly_name(&mut self.store, template_id, friendly_name)
    }

    fn prepare_enrollment(&mut self) -> CtapResult<()> {
        self.cancel_enrollment()?;
        self.ensure_idle()?;
        let state = EnrollState {
            enroll: Enroll::new().map_err(convert)?,
            detected: 0,
        };
        self.state = State::Enroll(state);
        Ok(())
    }

    fn capture_sample(
        &mut self,
        timeout_ms: Option<usize>,
    ) -> CtapResult<(Ctap2EnrollFeedback, usize, Option<Vec<u8>>)> {
        let State::Enroll(state) = &mut self.state else {
            return Err(Ctap2StatusCode::CTAP2_ERR_NO_OPERATIONS);
        };
        let timeout = timeout_ms.map(Timeout::new_ms);
        scheduling::wait_until(|| match state.enroll.progress() {
            None => true,
            _ if timeout.as_ref().is_some_and(|x| x.is_over()) => true,
            Some(EnrollProgress { detected, .. }) => state.detected < detected,
        });
        match state.enroll.progress() {
            None => {
                let state = self
                    .take_enroll()
                    .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)?;
                let template_id = state.enroll.result().map_err(convert)?.into_vec();
                // The sensor holds the template now. If we can't store the enrollment, delete
                // the template, or it stays behind without being enrolled.
                if let Err(error) = helper::insert_template(&mut self.store, template_id.clone()) {
                    delete_template(Some(&template_id)).map_err(convert)?;
                    return Err(error);
                }
                Ok((Ctap2EnrollFeedback::FpGood, 0, Some(template_id)))
            }
            Some(EnrollProgress {
                detected,
                remaining,
            }) if state.detected < detected => {
                state.detected = detected;
                Ok((Ctap2EnrollFeedback::FpGood, remaining.unwrap_or(1), None))
            }
            Some(EnrollProgress { remaining, .. }) => Ok((
                Ctap2EnrollFeedback::NoUserActivity,
                remaining.unwrap_or(1),
                None,
            )),
        }
    }

    fn cancel_enrollment(&mut self) -> CtapResult<()> {
        match self.take_enroll() {
            Some(state) => state.enroll.abort().map_err(convert),
            None => Ok(()),
        }
    }

    fn remove_enrollment(&mut self, template_id: &[u8]) -> CtapResult<()> {
        self.cancel_enrollment()?;
        self.ensure_idle()?;
        // Removing the enrollment first is enough to stop the finger from passing user
        // verification, even if deleting the template fails.
        helper::remove_template(&mut self.store, template_id)?;
        delete_template(Some(template_id)).map_err(convert)
    }

    fn check_fingerprint_init(&mut self) -> CtapResult<()> {
        self.cancel_enrollment()?;
        self.ensure_idle()?;
        let state = IdentifyState {
            identify: Some(Identify::new(None).map_err(convert)?),
        };
        self.state = State::Identify(state);
        Ok(())
    }

    fn check_fingerprint(&mut self, timeout_ms: usize) -> Result<(), FingerprintCheckError> {
        let State::Identify(state) = &mut self.state else {
            return Err(FingerprintCheckError::Other);
        };
        let identify = match &mut state.identify {
            Some(identify) => identify,
            None => state
                .identify
                .insert(Identify::new(None).map_err(|_| FingerprintCheckError::Other)?),
        };
        let timeout = Timeout::new_ms(timeout_ms);
        scheduling::wait_until(|| identify.is_done() || timeout.is_over());
        if identify.is_done() {
            let identify = state.identify.take().ok_or(FingerprintCheckError::Other)?;
            match identify
                .result()
                .map_err(|_| FingerprintCheckError::Other)?
            {
                IdentifyResult::NoMatch => Err(FingerprintCheckError::NoMatch),
                // The sensor matches against all its templates, so we check that the matched
                // one is enrolled.
                IdentifyResult::Match { template } => {
                    match helper::is_template_enrolled(&mut self.store, &template) {
                        Ok(true) => Ok(()),
                        Ok(false) => Err(FingerprintCheckError::NoMatch),
                        Err(_) => Err(FingerprintCheckError::Other),
                    }
                }
            }
        } else {
            Err(FingerprintCheckError::Timeout)
        }
    }

    fn check_fingerprint_complete(&mut self) -> CtapResult<()> {
        let state = self
            .take_identify()
            .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)?;
        match state.identify {
            Some(identify) => identify.abort().map_err(convert),
            None => Ok(()),
        }
    }

    fn fingerprint_kind(&self) -> FingerprintKind {
        FingerprintKind::Touch
    }

    fn max_capture_samples_required_for_enroll(&self) -> usize {
        30
    }
}

fn convert(error: Error) -> Ctap2StatusCode {
    match (Space::try_from(error.space()), Code::try_from(error.code())) {
        (_, Ok(Code::NotEnough)) => Ctap2StatusCode::CTAP2_ERR_FP_DATABASE_FULL,
        (Ok(Space::User | Space::Internal), _) => Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR,
        (Ok(Space::World), _) => Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE,
        _ => Ctap2StatusCode::CTAP1_ERR_OTHER,
    }
}
