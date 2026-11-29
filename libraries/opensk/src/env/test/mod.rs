// Copyright 2022-2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::api::clock::Clock;
use crate::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use crate::api::crypto::software_crypto::SoftwareCrypto;
use crate::api::customization::DEFAULT_CUSTOMIZATION;
#[cfg(feature = "fingerprint")]
use crate::api::fingerprint::{
    Ctap2EnrollFeedback, Fingerprint, FingerprintCheckError, FingerprintKind, helper,
};
use crate::api::key_store;
use crate::api::persist::{Persist, PersistIter};
use crate::api::rng::Rng;
use crate::api::user_presence::{UserPresence, UserPresenceResult, UserPresenceWaitResult};
#[cfg(feature = "fingerprint")]
use crate::ctap::fingerprint::TemplateInfo;
#[cfg(feature = "fingerprint")]
use crate::ctap::status_code::Ctap2StatusCode;
use crate::ctap::status_code::CtapResult;
use crate::env::Env;
use customization::TestCustomization;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::sync::{Arc, Mutex};
use wasefire_store::{BufferOptions, BufferStorage, Store};

pub mod customization;

pub struct TestEnv {
    rng: TestRng,
    user_presence: TestUserPresence,
    store: TestStore,
    customization: TestCustomization,
    clock: TestClock,
    soft_reset: bool,
    #[cfg(feature = "fingerprint")]
    fingerprint: TestFingerprint,
}

pub type TestRng = StdRng;

impl Rng for TestRng {}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestTimer {
    end_ms: usize,
}

#[derive(Clone, Debug, Default)]
pub struct TestClock {
    /// The current time, as advanced, in milliseconds.
    now_ms: Arc<Mutex<usize>>,
}

impl TestClock {
    pub fn now(&self) -> usize {
        *self.now_ms.lock().unwrap()
    }

    pub fn advance(&self, milliseconds: usize) {
        let mut locked_now_ms = self.now_ms.lock().unwrap();
        *locked_now_ms += milliseconds;
    }
}

impl Clock for TestClock {
    type Timer = TestTimer;

    fn make_timer(&mut self, milliseconds: usize) -> Self::Timer {
        TestTimer {
            end_ms: self.now() + milliseconds,
        }
    }

    fn is_elapsed(&mut self, timer: &Self::Timer) -> bool {
        self.now() >= timer.end_ms
    }

    #[cfg(feature = "debug_ctap")]
    fn timestamp_us(&mut self) -> usize {
        // Unused, but let's implement something because it's easy.
        self.now() * 1000
    }
}

pub struct TestUserPresence {
    check: Box<dyn Fn() -> UserPresenceResult>,
}

#[cfg(feature = "fingerprint")]
pub struct TestFingerprint {
    // TODO more complete fake
    /// The templates the sensor holds, whether they are enrolled or not.
    sensor_templates: Vec<Vec<u8>>,
    template_counter: usize,
    progress: Option<usize>,
    check: fn() -> Result<(), FingerprintCheckError>,
    /// The enrollments, i.e. the template IDs and friendly names the environment stores.
    store: TestStore,
}

pub struct TestWrite;

impl core::fmt::Write for TestWrite {
    fn write_str(&mut self, _: &str) -> core::fmt::Result {
        Ok(())
    }
}

fn new_storage() -> BufferStorage {
    // Use the Nordic configuration.
    const PAGE_SIZE: usize = 0x1000;
    const NUM_PAGES: usize = 20;
    let store = vec![0xff; NUM_PAGES * PAGE_SIZE].into_boxed_slice();
    let options = BufferOptions {
        word_size: 4,
        page_size: PAGE_SIZE,
        max_word_writes: 2,
        max_page_erases: 10000,
        strict_mode: true,
    };
    BufferStorage::new(store, options)
}

/// The persistent store, shared with the fingerprint implementation.
#[derive(Clone)]
pub struct TestStore(Arc<Mutex<Store<BufferStorage>>>);

impl Persist for TestStore {
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().find(key)?)
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        Ok(self.0.lock().unwrap().insert(key, value)?)
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        Ok(self.0.lock().unwrap().remove(key)?)
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        let keys: Vec<CtapResult<usize>> = self
            .0
            .lock()
            .unwrap()
            .iter()?
            .map(|handle| match handle {
                Ok(handle) => Ok(handle.get_key()),
                Err(error) => Err(error.into()),
            })
            .collect();
        Ok(Box::new(keys.into_iter()))
    }
}

impl HidConnection for TestEnv {
    // TODO: Implement I/O from canned requests/responses for integration testing.

    fn send(&mut self, _buf: &[u8; 64], _endpoint: UsbEndpoint) -> CtapResult<()> {
        Ok(())
    }

    fn recv(&mut self, _buf: &mut [u8; 64], _timeout_ms: usize) -> CtapResult<RecvStatus> {
        Ok(RecvStatus::Received(UsbEndpoint::MainHid))
    }
}

impl Default for TestEnv {
    fn default() -> Self {
        let rng = StdRng::seed_from_u64(0);
        let user_presence = TestUserPresence {
            check: Box::new(|| Ok(())),
        };
        let storage = new_storage();
        let store = TestStore(Arc::new(Mutex::new(Store::new(storage).ok().unwrap())));
        let customization = DEFAULT_CUSTOMIZATION.into();
        let clock = TestClock::default();
        #[cfg(feature = "fingerprint")]
        let fingerprint = TestFingerprint::new(store.clone());
        TestEnv {
            rng,
            user_presence,
            store,
            customization,
            clock,
            soft_reset: false,
            #[cfg(feature = "fingerprint")]
            fingerprint,
        }
    }
}

impl TestEnv {
    /// Makes software signing key generation fail on the current thread, across
    /// all environments. Other threads are unaffected. Call with false to reset.
    #[cfg(test)]
    pub(crate) fn fail_key_generation(&mut self, fail: bool) {
        crate::api::crypto::software_crypto::FAIL_KEY_GENERATION.set(fail);
    }

    /// Makes software signing fail on the current thread, across all environments.
    /// Other threads are unaffected. Call with false to reset.
    #[cfg(test)]
    pub(crate) fn fail_signing(&mut self, fail: bool) {
        crate::api::crypto::software_crypto::FAIL_SIGNING.set(fail);
    }

    /// Makes software ECDH key agreement fail on the current thread, across all
    /// environments. Other threads are unaffected. Call with false to reset.
    #[cfg(test)]
    pub(crate) fn fail_diffie_hellman(&mut self, fail: bool) {
        crate::api::crypto::software_crypto::FAIL_DIFFIE_HELLMAN.set(fail);
    }

    /// Pads exported software signing keys to the given length (and expects that
    /// length on import) on the current thread, across all environments. Other
    /// threads are unaffected. Call with None to reset.
    #[cfg(test)]
    pub(crate) fn set_wrapped_key_len(&mut self, len: Option<usize>) {
        crate::api::crypto::software_crypto::WRAPPED_KEY_LEN.set(len);
    }

    pub fn customization_mut(&mut self) -> &mut TestCustomization {
        &mut self.customization
    }

    pub fn seed_rng_from_u64(&mut self, seed: u64) {
        self.rng = StdRng::seed_from_u64(seed);
    }

    pub fn set_boots_after_soft_reset(&mut self, value: bool) {
        self.soft_reset = value;
    }

    #[cfg(feature = "fingerprint")]
    pub fn create_fingerprint(&mut self) -> CtapResult<Vec<u8>> {
        self.fingerprint().prepare_enrollment()?;
        let mut template_id = None;
        for _ in 0..self.fingerprint().max_capture_samples_required_for_enroll() {
            let (_, remaining_samples, hardware_id) = self.fingerprint().capture_sample(None)?;
            template_id = template_id.or(hardware_id);
            if remaining_samples == 0 {
                break;
            }
        }
        template_id.ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)
    }
}

impl TestUserPresence {
    pub fn set(&mut self, check: impl Fn() -> UserPresenceResult + 'static) {
        self.check = Box::new(check);
    }
}

#[cfg(feature = "fingerprint")]
impl TestFingerprint {
    fn new(store: TestStore) -> Self {
        TestFingerprint {
            sensor_templates: Vec::new(),
            template_counter: 0,
            progress: None,
            check: || Ok(()),
            store,
        }
    }

    /// Overrides the result of `check_fingerprint` when an enrolled template matches.
    pub fn set_check(&mut self, check: fn() -> Result<(), FingerprintCheckError>) {
        self.check = check;
    }

    /// Enrolls a template ID that the sensor doesn't hold.
    ///
    /// User verification is allowed, but no finger matches.
    pub fn add_enrollment(&mut self, template_id: Vec<u8>) -> CtapResult<()> {
        helper::insert_template(&mut self.store, template_id)
    }

    /// Adds a template to the sensor, without enrolling it.
    pub fn add_sensor_template(&mut self) -> Vec<u8> {
        self.template_counter += 1;
        let template_id = Vec::from(&self.template_counter.to_be_bytes());
        self.sensor_templates.push(template_id.clone());
        template_id
    }

    fn remove_sensor_template(&mut self, template_id: &[u8]) {
        if let Some(index) = self
            .sensor_templates
            .iter()
            .position(|sensor_template| sensor_template == template_id)
        {
            self.sensor_templates.remove(index);
        }
    }
}

impl UserPresence for TestUserPresence {
    fn check_init(&mut self) {}
    fn wait_with_timeout(
        &mut self,
        _buf: &mut [u8; 64],
        _timeout_ms: usize,
    ) -> UserPresenceWaitResult {
        Ok(((self.check)(), RecvStatus::Timeout))
    }
    fn check_complete(&mut self) {}
}

#[cfg(feature = "fingerprint")]
impl Fingerprint for TestFingerprint {
    fn init(&mut self) -> CtapResult<()> {
        let enrollments: Vec<Vec<u8>> = helper::list_templates(&mut self.store)?
            .into_iter()
            .map(|template_info| template_info.template_id)
            .collect();
        self.sensor_templates
            .retain(|template_id| enrollments.contains(template_id));
        Ok(())
    }

    fn list_enrollments(&mut self) -> CtapResult<Vec<TemplateInfo>> {
        helper::list_templates(&mut self.store)
    }

    fn set_friendly_name(&mut self, template_id: &[u8], friendly_name: String) -> CtapResult<()> {
        helper::set_friendly_name(&mut self.store, template_id, friendly_name)
    }

    fn prepare_enrollment(&mut self) -> CtapResult<()> {
        self.progress = Some(0);
        Ok(())
    }

    fn capture_sample(
        &mut self,
        _timeout_ms: Option<usize>,
    ) -> CtapResult<(Ctap2EnrollFeedback, usize, Option<Vec<u8>>)> {
        if let Some(progress) = self.progress {
            if progress == 0 {
                self.progress = Some(1);
                Ok((Ctap2EnrollFeedback::FpPoorQuality, 1, None))
            } else {
                self.progress = None;
                let template_id = self.add_sensor_template();
                // The sensor holds the template now. If the enrollment doesn't fit in the store,
                // delete it, or it stays behind without being enrolled.
                if let Err(error) = helper::insert_template(&mut self.store, template_id.clone()) {
                    self.remove_sensor_template(&template_id);
                    return Err(error);
                }
                Ok((Ctap2EnrollFeedback::FpGood, 0, Some(template_id)))
            }
        } else {
            Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)
        }
    }

    fn cancel_enrollment(&mut self) -> CtapResult<()> {
        self.progress = None;
        Ok(())
    }

    fn remove_enrollment(&mut self, template_id: &[u8]) -> CtapResult<()> {
        helper::remove_template(&mut self.store, template_id)?;
        self.remove_sensor_template(template_id);
        Ok(())
    }

    fn check_fingerprint_init(&mut self) -> CtapResult<()> {
        Ok(())
    }

    fn check_fingerprint(&mut self, _timeout_ms: usize) -> Result<(), FingerprintCheckError> {
        // The sensor matches the template it created last, whether it is enrolled or not.
        let template_id = self
            .sensor_templates
            .last()
            .ok_or(FingerprintCheckError::NoMatch)?
            .clone();
        match helper::is_template_enrolled(&mut self.store, &template_id) {
            Ok(true) => (self.check)(),
            Ok(false) => Err(FingerprintCheckError::NoMatch),
            Err(_) => Err(FingerprintCheckError::Other),
        }
    }

    fn check_fingerprint_complete(&mut self) -> CtapResult<()> {
        Ok(())
    }

    fn fingerprint_kind(&self) -> FingerprintKind {
        FingerprintKind::Touch
    }

    fn max_capture_samples_required_for_enroll(&self) -> usize {
        2
    }
}

impl key_store::Helper for TestEnv {}

impl Env for TestEnv {
    type Rng = TestRng;
    type UserPresence = TestUserPresence;
    type Persist = TestStore;
    type KeyStore = Self;
    type Clock = TestClock;
    type Write = TestWrite;
    type Customization = TestCustomization;
    type HidConnection = Self;
    type Crypto = SoftwareCrypto;
    #[cfg(feature = "fingerprint")]
    type Fingerprint = TestFingerprint;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        &mut self.user_presence
    }

    #[cfg(feature = "fingerprint")]
    fn fingerprint(&mut self) -> &mut Self::Fingerprint {
        &mut self.fingerprint
    }

    fn persist(&mut self) -> &mut TestStore {
        &mut self.store
    }

    fn key_store(&mut self) -> &mut Self {
        self
    }

    fn clock(&mut self) -> &mut Self::Clock {
        &mut self.clock
    }

    fn write(&mut self) -> Self::Write {
        TestWrite
    }

    fn customization(&self) -> &Self::Customization {
        &self.customization
    }

    fn hid_connection(&mut self) -> &mut Self {
        self
    }

    fn boots_after_soft_reset(&self) -> bool {
        self.soft_reset
    }

    fn firmware_version(&self) -> Option<u64> {
        Some(0)
    }
}

#[cfg(test)]
#[allow(clippy::module_inception)]
mod test {
    use super::*;

    #[test]
    fn test_clock() {
        let mut clock = TestClock::default();
        let timer = clock.make_timer(3);
        assert!(!clock.is_elapsed(&timer));
        clock.advance(2);
        assert!(!clock.is_elapsed(&timer));
        clock.advance(1);
        assert!(clock.is_elapsed(&timer));
    }

    #[test]
    fn test_soft_reset() {
        let mut env = TestEnv::default();
        assert!(!env.boots_after_soft_reset());
        env.set_boots_after_soft_reset(true);
        assert!(env.boots_after_soft_reset());
        env.set_boots_after_soft_reset(false);
        assert!(!env.boots_after_soft_reset());
    }
}
