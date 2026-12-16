use crate::api::persist::{Persist, keys};
use crate::ctap::fingerprint::TemplateInfo;
use crate::ctap::status_code::{Ctap2StatusCode, CtapResult};
use crate::ctap::{cbor_read, cbor_write};
use alloc::string::String;
use alloc::vec::Vec;
use core::convert::TryFrom;
use sk_cbor as cbor;

#[derive(Debug, PartialEq, Eq)]
pub enum FingerprintKind {
    Touch = 1,
    Swipe = 2,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FingerprintCheckError {
    NoMatch,
    Timeout,
    Other,
}

/// Status code for enrolling fingerprints
///
/// See lastEnrollSampleStatus in section authenticatorBioEnrollment
#[derive(Debug, PartialEq, Eq)]
pub enum Ctap2EnrollFeedback {
    FpGood = 0x00,
    FpTooHigh = 0x01,
    FpTooLow = 0x02,
    FpTooLeft = 0x03,
    FpTooRight = 0x04,
    FpTooFast = 0x05,
    FpTooSlow = 0x06,
    FpPoorQuality = 0x07,
    FpTooSkewed = 0x08,
    FpTooShort = 0x09,
    FpMergeFailure = 0x0A,
    FpExists = 0x0B,
    // 0x0C is intentionally unused
    NoUserActivity = 0x0D,
    NoUserPresenceTransition = 0x0E,
}

impl From<Ctap2EnrollFeedback> for cbor::Value {
    fn from(feedback: Ctap2EnrollFeedback) -> Self {
        (feedback as u64).into()
    }
}

pub trait Fingerprint {
    /// Initializes the fingerprint sensor.
    ///
    /// This is called once at startup, before any other method. Implementations should use it to
    /// delete templates that are not enrolled, for instance left over from an enrollment that the
    /// authenticator lost power during.
    fn init(&mut self) -> CtapResult<()>;

    /// Lists the enrolled fingerprints, with their friendly names.
    ///
    /// This list defines which fingerprints are enrolled: [`Fingerprint::check_fingerprint`] must
    /// not match a template that is missing from it.
    fn list_enrollments(&mut self) -> CtapResult<Vec<TemplateInfo>>;

    /// Sets the friendly name of an enrolled fingerprint.
    ///
    /// Returns `Err(CTAP2_ERR_INVALID_OPTION)` if the template ID is not enrolled.
    fn set_friendly_name(&mut self, template_id: &[u8], friendly_name: String) -> CtapResult<()>;

    /// Starts the fingerprint enrollment process.
    fn prepare_enrollment(&mut self) -> CtapResult<()>;

    /// Captures a fingerprint image.
    ///
    /// Waits for the user to present a finger.
    /// If `timeout_ms` is provided, the function times out on user inaction.
    /// `prepare_enrollment` must be called first.
    /// A returned `Ctap2StatusCode` indicates an unexpected failure processing
    /// the command.
    ///
    /// This function returns:
    /// - The `Ctap2EnrollFeedback` contains expected errors from the
    ///   fingerprint capture process.
    /// - The expected number of remaining samples.
    /// - Eventually, a hardware ID for this template.
    ///
    /// The template ID must be returned until remaining samples is 0.
    /// When or how often it is returned is up to the implementation, but it
    /// needs to be consistent if returned more than once.
    /// This ID is different from the FIDO template ID, but they are
    /// mapped to each other in OpenSK. This should happen exactly when the
    /// returned number of `remainingSamples` is 0.
    ///
    /// Returning 0 remaining samples enrolls the template, i.e. it has to appear in
    /// [`Fingerprint::list_enrollments`] from then on. If the implementation can't store the
    /// enrollment, it has to delete the template from the sensor and return
    /// `Err(CTAP2_ERR_FP_DATABASE_FULL)`, or the template stays behind without being enrolled.
    ///
    /// There is always only one fingerprint enrollment in progress, and the
    /// capture implicitly refers to that.
    fn capture_sample(
        &mut self,
        timeout_ms: Option<usize>,
    ) -> CtapResult<(Ctap2EnrollFeedback, usize, Option<Vec<u8>>)>;

    /// Cancel a fingerprint enrollment.
    fn cancel_enrollment(&mut self) -> CtapResult<()>;

    /// Deletes the enrollment matching the given template ID.
    ///
    /// Removes both the template from the sensor and the enrollment from
    /// [`Fingerprint::list_enrollments`].
    ///
    /// Returns `Err(CTAP2_ERR_INVALID_OPTION)` if the template ID is not enrolled.
    fn remove_enrollment(&mut self, template_id: &[u8]) -> CtapResult<()>;

    /// Initialize hardware to prepare a fingerprint check.
    ///
    /// Called before [`check_fingerprint`].
    /// Useful for starting any operation that needs to happen before
    /// potentially repeated fingerprint checks, such as blinking LEDs.
    fn check_fingerprint_init(&mut self) -> CtapResult<()>;

    /// Collects a fingerprint from the user and verifies it.
    ///
    /// Waits for the user to present a finger, or the timeout to pass.
    /// Returns Ok if the fingerprint was valid, and an error otherwise.
    ///
    /// Only enrolled fingerprints are valid. If the sensor matches a template that
    /// [`Fingerprint::list_enrollments`] doesn't list, this is a `NoMatch`.
    fn check_fingerprint(&mut self, timeout_ms: usize) -> Result<(), FingerprintCheckError>;

    /// Deinitilize hardware after a fingerprint check.
    ///
    /// Called after [`check_fingerprint`] is finished.
    fn check_fingerprint_complete(&mut self) -> CtapResult<()>;

    /// The kind of fingerprint sensor.
    fn fingerprint_kind(&self) -> FingerprintKind;

    /// Maximum number of good samples required for enrollment.
    fn max_capture_samples_required_for_enroll(&self) -> usize;
}

/// Stores fingerprint enrollments in the persistent store.
///
/// Implementations of [`Fingerprint`] that can reach their [`Persist`] implementation can use
/// these functions instead of writing their own storage. They keep the template ID and the
/// friendly name of each enrolled fingerprint in `keys::TEMPLATE_INFOS`, which caps the number of
/// enrollments.
///
/// Call [`insert_template`] when an enrollment finishes, and [`remove_template`] when the template
/// is deleted from the sensor. Since the enrollment is what makes a template usable, deleting it
/// from the store is enough to stop a template from passing user verification, as long as
/// [`Fingerprint::check_fingerprint`] consults [`is_template_enrolled`].
pub mod helper {
    use super::*;

    /// Lists the stored enrollments.
    pub fn list_templates(persist: &mut impl Persist) -> CtapResult<Vec<TemplateInfo>> {
        let mut template_infos = Vec::new();
        for key in keys::TEMPLATE_INFOS {
            if let Some(data) = persist.find(key)? {
                template_infos.push(parse_template_info(&data)?);
            }
        }
        Ok(template_infos)
    }

    /// Returns whether the template ID belongs to a stored enrollment.
    pub fn is_template_enrolled(
        persist: &mut impl Persist,
        template_id: &[u8],
    ) -> CtapResult<bool> {
        Ok(find_template(persist, template_id)?.is_some())
    }

    /// Stores a new enrollment, without a friendly name.
    ///
    /// We shouldn't try to create the same template ID twice, so if it already exists, return an
    /// internal error.
    ///
    /// Returns `Err(CTAP2_ERR_FP_DATABASE_FULL)` if the storage is full.
    pub fn insert_template(persist: &mut impl Persist, template_id: Vec<u8>) -> CtapResult<()> {
        let mut new_key = None;
        for key in keys::TEMPLATE_INFOS {
            if let Some(data) = persist.find(key)? {
                if parse_template_info(&data)?.template_id == template_id {
                    return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
                }
            } else if new_key.is_none() {
                new_key = Some(key);
            }
        }
        let key = new_key.ok_or(Ctap2StatusCode::CTAP2_ERR_FP_DATABASE_FULL)?;
        let template_info = TemplateInfo {
            template_id,
            template_friendly_name: None,
        };
        write_template_info(persist, key, template_info)
    }

    /// Removes the enrollment matching the template ID.
    ///
    /// Returns `Err(CTAP2_ERR_INVALID_OPTION)` if the template ID is not enrolled.
    pub fn remove_template(persist: &mut impl Persist, template_id: &[u8]) -> CtapResult<()> {
        let (key, _) = find_template(persist, template_id)?
            .ok_or(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)?;
        persist.remove(key)
    }

    /// Sets the friendly name of the enrollment matching the template ID.
    ///
    /// Returns `Err(CTAP2_ERR_INVALID_OPTION)` if the template ID is not enrolled.
    pub fn set_friendly_name(
        persist: &mut impl Persist,
        template_id: &[u8],
        friendly_name: String,
    ) -> CtapResult<()> {
        let (key, mut template_info) = find_template(persist, template_id)?
            .ok_or(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)?;
        template_info.template_friendly_name = Some(friendly_name);
        write_template_info(persist, key, template_info)
    }

    /// Returns the store key and enrollment matching the template ID, if any.
    fn find_template(
        persist: &mut impl Persist,
        template_id: &[u8],
    ) -> CtapResult<Option<(usize, TemplateInfo)>> {
        for key in keys::TEMPLATE_INFOS {
            if let Some(data) = persist.find(key)? {
                let template_info = parse_template_info(&data)?;
                if template_info.template_id == template_id {
                    return Ok(Some((key, template_info)));
                }
            }
        }
        Ok(None)
    }

    fn parse_template_info(data: &[u8]) -> CtapResult<TemplateInfo> {
        let cbor_value =
            cbor_read(data).map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)?;
        TemplateInfo::try_from(cbor_value)
    }

    fn write_template_info(
        persist: &mut impl Persist,
        key: usize,
        template_info: TemplateInfo,
    ) -> CtapResult<()> {
        let mut data = Vec::new();
        cbor_write(cbor::Value::from(template_info), &mut data)?;
        persist.insert(key, &data)
    }
}

#[cfg(test)]
mod test {
    use super::helper;
    use crate::api::persist::keys;
    use crate::ctap::status_code::Ctap2StatusCode;
    use crate::env::Env;
    use crate::env::test::TestEnv;
    use alloc::string::{String, ToString};
    use alloc::vec;

    #[test]
    fn test_helper_insert_remove_template() {
        let mut env = TestEnv::default();
        let persist = env.persist();

        assert_eq!(helper::list_templates(persist).unwrap(), vec![]);
        assert_eq!(helper::is_template_enrolled(persist, &[0x00]), Ok(false));
        assert_eq!(helper::insert_template(persist, vec![0x00]), Ok(()));
        assert_eq!(helper::is_template_enrolled(persist, &[0x00]), Ok(true));
        let template_info = &helper::list_templates(persist).unwrap()[0];
        assert_eq!(template_info.template_id, &[0x00]);
        assert_eq!(template_info.template_friendly_name, None);
        assert_eq!(helper::remove_template(persist, &[0x00]), Ok(()));
        assert_eq!(helper::list_templates(persist).unwrap(), vec![]);
        assert_eq!(
            helper::remove_template(persist, &[0x00]),
            Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)
        );
    }

    #[test]
    fn test_helper_insert_template_twice() {
        let mut env = TestEnv::default();
        let persist = env.persist();

        assert_eq!(helper::insert_template(persist, vec![0x00]), Ok(()));
        assert_eq!(
            helper::insert_template(persist, vec![0x00]),
            Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)
        );
    }

    #[test]
    fn test_helper_insert_template_full() {
        let mut env = TestEnv::default();
        let persist = env.persist();

        for i in keys::TEMPLATE_INFOS {
            assert_eq!(helper::insert_template(persist, vec![i as u8]), Ok(()));
        }
        assert_eq!(
            helper::insert_template(persist, vec![0xFF]),
            Err(Ctap2StatusCode::CTAP2_ERR_FP_DATABASE_FULL)
        );
    }

    #[test]
    fn test_helper_friendly_name() {
        let mut env = TestEnv::default();
        let persist = env.persist();

        assert_eq!(
            helper::set_friendly_name(persist, &[0x00], "Name".to_string()),
            Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)
        );
        assert_eq!(helper::insert_template(persist, vec![0x00]), Ok(()));
        assert_eq!(
            helper::set_friendly_name(persist, &[0x00], "Name".to_string()),
            Ok(())
        );
        let template_info = &helper::list_templates(persist).unwrap()[0];
        assert_eq!(
            template_info.template_friendly_name,
            Some(String::from("Name"))
        );
        assert_eq!(helper::remove_template(persist, &[0x00]), Ok(()));
        assert_eq!(
            helper::set_friendly_name(persist, &[0x00], "Name".to_string()),
            Err(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)
        );
    }
}
