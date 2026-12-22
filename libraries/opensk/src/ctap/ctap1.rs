// Copyright 2019-2023 Google LLC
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

use super::apdu::{Apdu, ApduStatusCode};
use super::data_formats::SignatureAlgorithm;
use super::{CtapState, filter_listed_credential};
use crate::api::crypto::EC_FIELD_SIZE;
use crate::api::crypto::ec_signing::{self, EcPublicKey, EcSecretKey, EcSignature};
use crate::api::key_store::{CredentialSource, KeyStore};
use crate::api::persist::{Attestation, AttestationId, Persist};
use crate::api::private_key::PrivateKey;
use crate::env::{EcdsaPk, EcdsaSk, Env};
use alloc::vec::Vec;
use arrayref::{array_ref, mut_array_refs};
use core::convert::TryFrom;

// For now, they're the same thing with apdu.rs containing the authoritative definition
pub type Ctap1StatusCode = ApduStatusCode;

impl From<ec_signing::Error> for Ctap1StatusCode {
    fn from(_: ec_signing::Error) -> Self {
        Self::SW_INTERNAL_EXCEPTION
    }
}

// The specification referenced in this file is at:
// https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.pdf

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ctap1Flags {
    CheckOnly = 0x07,
    EnforceUpAndSign = 0x03,
    DontEnforceUpAndSign = 0x08,
}

impl TryFrom<u8> for Ctap1Flags {
    type Error = Ctap1StatusCode;

    fn try_from(value: u8) -> Result<Ctap1Flags, Ctap1StatusCode> {
        match value {
            0x07 => Ok(Ctap1Flags::CheckOnly),
            0x03 => Ok(Ctap1Flags::EnforceUpAndSign),
            0x08 => Ok(Ctap1Flags::DontEnforceUpAndSign),
            _ => Err(Ctap1StatusCode::SW_WRONG_DATA),
        }
    }
}

impl From<Ctap1Flags> for u8 {
    fn from(flags: Ctap1Flags) -> u8 {
        flags as u8
    }
}

#[derive(Debug, PartialEq, Eq)]
enum U2fCommand {
    Register {
        challenge: [u8; 32],
        application: [u8; 32],
    },
    Authenticate {
        challenge: [u8; 32],
        application: [u8; 32],
        key_handle: Vec<u8>,
        flags: Ctap1Flags,
    },
    Version,
    VendorSpecific {
        payload: Vec<u8>,
    },
}

impl TryFrom<&[u8]> for U2fCommand {
    type Error = Ctap1StatusCode;

    fn try_from(message: &[u8]) -> Result<Self, Ctap1StatusCode> {
        let apdu = Apdu::try_from(message)?;
        let lc = apdu.lc as usize;

        // ISO7816 APDU Header format. Each cell is 1 byte. Note that the CTAP flavor always
        // encodes the length on 3 bytes and doesn't use the field "Le" (Length Expected).
        // We keep the 2 byte of "Le" for the packet length in mind, but always ignore its value.
        // Lc is using big-endian encoding
        // +-----+-----+----+----+-----+-----+-----+
        // | CLA | INS | P1 | P2 | Lc1 | Lc2 | Lc3 |
        // +-----+-----+----+----+-----+-----+-----+
        if apdu.header.cla != Ctap1Command::CTAP1_CLA {
            return Err(Ctap1StatusCode::SW_CLA_INVALID);
        }

        // Since there is always request data, the expected length is either omitted or
        // encoded in 2 bytes.
        if lc != apdu.data.len() && lc + 2 != apdu.data.len() {
            return Err(Ctap1StatusCode::SW_WRONG_LENGTH);
        }

        match apdu.header.ins {
            // U2F raw message format specification, Section 4.1
            // +-----------------+-------------------+
            // + Challenge (32B) | Application (32B) |
            // +-----------------+-------------------+
            Ctap1Command::U2F_REGISTER => {
                if lc != 64 {
                    return Err(Ctap1StatusCode::SW_WRONG_LENGTH);
                }
                Ok(Self::Register {
                    challenge: *array_ref!(apdu.data, 0, 32),
                    application: *array_ref!(apdu.data, 32, 32),
                })
            }

            // U2F raw message format specification, Section 5.1
            // +-----------------+-------------------+---------------------+------------+
            // + Challenge (32B) | Application (32B) | key handle len (1B) | key handle |
            // +-----------------+-------------------+---------------------+------------+
            Ctap1Command::U2F_AUTHENTICATE => {
                if lc < 65 {
                    return Err(Ctap1StatusCode::SW_WRONG_LENGTH);
                }
                let handle_length = apdu.data[64] as usize;
                if lc != 65 + handle_length {
                    return Err(Ctap1StatusCode::SW_WRONG_LENGTH);
                }
                let flag = Ctap1Flags::try_from(apdu.header.p1)?;
                Ok(Self::Authenticate {
                    challenge: *array_ref!(apdu.data, 0, 32),
                    application: *array_ref!(apdu.data, 32, 32),
                    key_handle: apdu.data[65..].to_vec(),
                    flags: flag,
                })
            }

            // U2F raw message format specification, Section 6.1
            Ctap1Command::U2F_VERSION => {
                if lc != 0 {
                    return Err(Ctap1StatusCode::SW_WRONG_LENGTH);
                }
                Ok(Self::Version)
            }

            // For Vendor specific command.
            Ctap1Command::VENDOR_SPECIFIC_FIRST..=Ctap1Command::VENDOR_SPECIFIC_LAST => {
                Ok(Self::VendorSpecific {
                    payload: apdu.data.to_vec(),
                })
            }

            _ => Err(Ctap1StatusCode::SW_INS_INVALID),
        }
    }
}

fn to_uncompressed<E: Env>(public_key: &EcdsaPk<E>) -> [u8; 1 + 2 * EC_FIELD_SIZE] {
    // Formatting according to:
    // https://tools.ietf.org/id/draft-jivsov-ecc-compact-05.html#overview
    const B0_BYTE_MARKER: u8 = 0x04;
    let mut representation = [0; 1 + 2 * EC_FIELD_SIZE];
    let (marker, x, y) = mut_array_refs![&mut representation, 1, EC_FIELD_SIZE, EC_FIELD_SIZE];
    marker[0] = B0_BYTE_MARKER;
    public_key.to_coordinates(x, y);
    representation
}

pub struct Ctap1Command {}

impl Ctap1Command {
    const CTAP1_CLA: u8 = 0;
    // This byte is used in Register, but only serves backwards compatibility.
    const LEGACY_BYTE: u8 = 0x05;
    // User presence indicator bytes as defined in Section 5.4 of the U2F specification.
    const NO_USER_PRESENCE_BYTE: u8 = 0x00;
    const USER_PRESENCE_INDICATOR_BYTE: u8 = 0x01;

    // CTAP1/U2F commands
    // U2F raw message format specification 1.2 (version 20170411)
    const U2F_REGISTER: u8 = 0x01;
    const U2F_AUTHENTICATE: u8 = 0x02;
    const U2F_VERSION: u8 = 0x03;
    const VENDOR_SPECIFIC_FIRST: u8 = 0x40;
    const VENDOR_SPECIFIC_LAST: u8 = 0xBF;

    pub fn process_command<E: Env>(
        env: &mut E,
        message: &[u8],
        ctap_state: &mut CtapState<E>,
    ) -> Result<Vec<u8>, Ctap1StatusCode> {
        if !ctap_state
            .allows_ctap1(env)
            .map_err(|_| Ctap1StatusCode::SW_INTERNAL_EXCEPTION)?
        {
            return Err(Ctap1StatusCode::SW_COMMAND_NOT_ALLOWED);
        }
        let command = U2fCommand::try_from(message)?;
        match command {
            U2fCommand::Register {
                challenge,
                application,
            } => {
                if !ctap_state.u2f_up_state.consume_up(env) {
                    return Err(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED);
                }
                Ctap1Command::process_register(env, challenge, application)
            }

            U2fCommand::Authenticate {
                challenge,
                application,
                key_handle,
                flags,
            } => Ctap1Command::process_authenticate(
                env,
                challenge,
                application,
                key_handle,
                flags,
                ctap_state,
            ),

            // U2F raw message format specification (version 20170411) section 6.3
            U2fCommand::Version => Ok(Vec::<u8>::from(super::U2F_VERSION_STRING)),

            U2fCommand::VendorSpecific { .. } => Err(Ctap1StatusCode::SW_INS_INVALID),
        }
    }

    // U2F raw message format specification (version 20170411) section 4.3
    // In case of success we need to send back the following reply
    // (excluding ISO7816 success code)
    // +------+--------------------+---------------------+------------+------------+------+
    // + 0x05 | User pub key (65B) | key handle len (1B) | key handle | X.509 Cert | Sign |
    // +------+--------------------+---------------------+------------+------------+------+
    //
    // Where Sign is an ECDSA signature over the following structure:
    // +------+-------------------+-----------------+------------+--------------------+
    // + 0x00 | application (32B) | challenge (32B) | key handle | User pub key (65B) |
    // +------+-------------------+-----------------+------------+--------------------+
    fn process_register<E: Env>(
        env: &mut E,
        challenge: [u8; 32],
        application: [u8; 32],
    ) -> Result<Vec<u8>, Ctap1StatusCode> {
        let sk = EcdsaSk::<E>::random(env.rng())?;
        let pk = sk.public_key();
        let private_key = PrivateKey::<E>::Ecdsa(sk);
        let wrapped_private_key = private_key.to_cbor();
        let credential_source = CredentialSource {
            wrapped_private_key,
            rp_id_hash: application,
            cred_protect_policy: None,
            cred_blob: None,
        };
        let key_handle = env
            .key_store()
            .wrap_credential(credential_source)
            .map_err(|_| Ctap1StatusCode::SW_INTERNAL_EXCEPTION)?;
        if key_handle.len() > 0xFF {
            // U2F encodes the key handle length in a single byte.
            return Err(Ctap1StatusCode::SW_INTERNAL_EXCEPTION);
        }

        let Attestation {
            wrapped_private_key,
            certificate,
        } = env
            .persist()
            .get_attestation(AttestationId::Batch)
            .map_err(|_| Ctap1StatusCode::SW_INTERNAL_EXCEPTION)?
            .ok_or(Ctap1StatusCode::SW_INTERNAL_EXCEPTION)?;

        let mut response = Vec::with_capacity(105 + key_handle.len() + certificate.len());
        response.push(Ctap1Command::LEGACY_BYTE);
        let user_pk = to_uncompressed::<E>(&pk);
        response.extend_from_slice(&user_pk);
        response.push(key_handle.len() as u8);
        response.extend(key_handle.clone());
        response.extend_from_slice(&certificate);

        // The first byte is reserved.
        let mut signature_data = Vec::with_capacity(66 + key_handle.len());
        signature_data.push(0x00);
        signature_data.extend(&application);
        signature_data.extend(&challenge);
        signature_data.extend(key_handle);
        signature_data.extend_from_slice(&user_pk);

        let attestation_key = EcdsaSk::<E>::import(&wrapped_private_key)
            .ok_or(Ctap1StatusCode::SW_INTERNAL_EXCEPTION)?;
        let signature = attestation_key.sign(&signature_data)?;

        response.extend(signature.to_der());
        Ok(response)
    }

    // U2F raw message format specification (version 20170411) section 5.4
    // In case of success we need to send back the following reply
    // (excluding ISO7816 success code)
    // +---------+--------------+-----------+
    // + UP (1B) | Counter (4B) | Signature |
    // +---------+--------------+-----------+
    // UP only has 2 defined values:
    //  - 0x00: user presence was not verified
    //  - 0x01: user presence was verified
    //
    // Where Signature is an ECDSA signature over the following structure:
    // +-------------------+---------+--------------+-----------------+
    // + application (32B) | UP (1B) | Counter (4B) | challenge (32B) |
    // +-------------------+---------+--------------+-----------------+
    fn process_authenticate<E: Env>(
        env: &mut E,
        challenge: [u8; 32],
        application: [u8; 32],
        key_handle: Vec<u8>,
        flags: Ctap1Flags,
        ctap_state: &mut CtapState<E>,
    ) -> Result<Vec<u8>, Ctap1StatusCode> {
        let credential_source = env
            .key_store()
            .unwrap_credential(&key_handle, &application)
            .map_err(|_| Ctap1StatusCode::SW_WRONG_DATA)?;
        let credential_source = filter_listed_credential(credential_source, false)
            .ok_or(Ctap1StatusCode::SW_WRONG_DATA)?;
        // U2F only supports ES256, including for the check-only operation.
        // Parse the algorithm tag without importing the key to avoid expensive
        // key derivation on CheckOnly or while polling for user presence.
        let (algorithm, wrapped_bytes) =
            PrivateKey::<E>::parse_cbor(credential_source.wrapped_private_key)
                .map_err(|_| Ctap1StatusCode::SW_WRONG_DATA)?;
        if algorithm != SignatureAlgorithm::Es256 {
            return Err(Ctap1StatusCode::SW_WRONG_DATA);
        }
        if flags == Ctap1Flags::CheckOnly {
            return Err(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED);
        }
        // The order is important due to side effects of checking user presence.
        if flags == Ctap1Flags::EnforceUpAndSign && !ctap_state.u2f_up_state.consume_up(env) {
            return Err(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED);
        }
        ctap_state
            .increment_global_signature_counter(env)
            .map_err(|_| Ctap1StatusCode::SW_WRONG_DATA)?;
        let user_presence = if flags == Ctap1Flags::EnforceUpAndSign {
            Ctap1Command::USER_PRESENCE_INDICATOR_BYTE
        } else {
            Ctap1Command::NO_USER_PRESENCE_BYTE
        };
        let mut signature_data = ctap_state
            .generate_auth_data(env, &application, user_presence)
            .map_err(|_| Ctap1StatusCode::SW_WRONG_DATA)?;
        signature_data.extend(&challenge);
        let private_key = PrivateKey::<E>::from_raw(algorithm, &wrapped_bytes)
            .map_err(|_| Ctap1StatusCode::SW_INTERNAL_EXCEPTION)?;
        let signature = private_key
            .sign_and_encode(&signature_data)
            .map_err(|_| Ctap1StatusCode::SW_INTERNAL_EXCEPTION)?;

        let mut response = signature_data[application.len()..application.len() + 5].to_vec();
        response.extend(&signature);
        Ok(response)
    }
}

#[cfg(test)]
mod test {
    use super::super::TOUCH_TIMEOUT_MS;
    use super::super::U2F_VERSION_STRING;
    use super::super::data_formats::CredentialProtectionPolicy;
    use super::*;
    use crate::api::crypto::sha256::Sha256;
    use crate::api::customization::Customization;
    use crate::api::key_store::CBOR_CREDENTIAL_ID_SIZE;
    #[cfg(feature = "config_command")]
    use crate::ctap::config_command;
    use crate::env::Sha;
    use crate::env::test::TestEnv;

    fn create_register_message(application: &[u8; 32]) -> Vec<u8> {
        let mut message = vec![
            Ctap1Command::CTAP1_CLA,
            Ctap1Command::U2F_REGISTER,
            0x00,
            0x00,
            0x00,
            0x00,
            0x40,
        ];
        let challenge = [0x0C; 32];
        message.extend(&challenge);
        message.extend(application);
        message
    }

    fn create_authenticate_message(
        application: &[u8; 32],
        flags: Ctap1Flags,
        key_handle: &[u8],
    ) -> Vec<u8> {
        let mut message = vec![
            Ctap1Command::CTAP1_CLA,
            Ctap1Command::U2F_AUTHENTICATE,
            flags.into(),
            0x00,
            0x00,
        ];
        message.extend(&(65 + CBOR_CREDENTIAL_ID_SIZE as u16).to_be_bytes());
        let challenge = [0x0C; 32];
        message.extend(&challenge);
        message.extend(application);
        message.push(CBOR_CREDENTIAL_ID_SIZE as u8);
        message.extend(key_handle);
        message
    }

    /// Creates an example wrapped credential and RP ID hash.
    fn create_wrapped_credential(env: &mut TestEnv) -> (Vec<u8>, [u8; 32]) {
        let private_key = PrivateKey::new_ecdsa(env).unwrap();
        let wrapped_private_key = private_key.to_cbor();
        let rp_id_hash = Sha::<TestEnv>::digest(b"example.com");
        let credential_source = CredentialSource {
            wrapped_private_key,
            rp_id_hash,
            cred_protect_policy: None,
            cred_blob: None,
        };
        let key_handle = env.key_store().wrap_credential(credential_source).unwrap();
        (key_handle, rp_id_hash)
    }

    const TEST_CHALLENGE: [u8; 32] = [0x0C; 32];
    const TEST_APPLICATION: [u8; 32] = [0x0A; 32];

    fn set_batch_attestation(env: &mut TestEnv) -> Attestation {
        let attestation = Attestation {
            wrapped_private_key: vec![0x41; 32],
            certificate: vec![0x99; 20],
        };
        env.persist()
            .set_attestation(AttestationId::Batch, Some(&attestation))
            .unwrap();
        attestation
    }

    #[test]
    fn register_reports_key_generation_failure() {
        let mut env = TestEnv::default();
        set_batch_attestation(&mut env);
        env.fail_key_generation(true);
        assert_eq!(
            Ctap1Command::process_register(&mut env, TEST_CHALLENGE, TEST_APPLICATION),
            Err(Ctap1StatusCode::SW_INTERNAL_EXCEPTION)
        );
        env.fail_key_generation(false);
    }

    #[test]
    fn register_reports_signing_failure() {
        let mut env = TestEnv::default();
        set_batch_attestation(&mut env);
        env.fail_signing(true);
        assert_eq!(
            Ctap1Command::process_register(&mut env, TEST_CHALLENGE, TEST_APPLICATION),
            Err(Ctap1StatusCode::SW_INTERNAL_EXCEPTION)
        );
        env.fail_signing(false);
    }

    #[test]
    #[cfg(feature = "es384")]
    fn es384_handle_is_invalid_for_u2f() {
        let mut env = TestEnv::default();
        let mut state = CtapState::new(&mut env);
        let key = PrivateKey::new(&mut env, SignatureAlgorithm::Es384).unwrap();
        let handle = env
            .key_store()
            .wrap_credential(CredentialSource {
                wrapped_private_key: key.to_cbor(),
                rp_id_hash: TEST_APPLICATION,
                cred_protect_policy: None,
                cred_blob: None,
            })
            .unwrap();
        let counter = env.persist().global_signature_counter().unwrap();
        assert!(!state.u2f_up_state.consume_up(&mut env));
        state.u2f_up_state.grant_up(&mut env);
        for flags in [
            Ctap1Flags::CheckOnly,
            Ctap1Flags::EnforceUpAndSign,
            Ctap1Flags::DontEnforceUpAndSign,
        ] {
            let message = create_authenticate_message(&TEST_APPLICATION, flags, &handle);
            assert_eq!(
                Ctap1Command::process_command(&mut env, &message, &mut state),
                Err(Ctap1StatusCode::SW_WRONG_DATA)
            );
        }
        assert_eq!(env.persist().global_signature_counter().unwrap(), counter);
        assert!(state.u2f_up_state.consume_up(&mut env));
    }

    #[test]
    fn authenticate_reports_signing_failure() {
        let mut env = TestEnv::default();
        let mut state = CtapState::new(&mut env);
        let (key_handle, application) = create_wrapped_credential(&mut env);
        let message = create_authenticate_message(
            &application,
            Ctap1Flags::DontEnforceUpAndSign,
            &key_handle,
        );
        env.fail_signing(true);
        assert_eq!(
            Ctap1Command::process_command(&mut env, &message, &mut state),
            Err(Ctap1StatusCode::SW_INTERNAL_EXCEPTION)
        );
        env.fail_signing(false);
    }

    #[test]
    #[cfg(feature = "config_command")]
    fn test_process_allowed() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);
        config_command::toggle_always_uv(&mut env).unwrap();

        let application = [0x0A; 32];
        let message = create_register_message(&application);
        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_COMMAND_NOT_ALLOWED));
    }

    #[test]
    fn test_process_register() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let application = [0x0A; 32];
        let message = create_register_message(&application);
        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        // Certificate and private key are missing
        assert_eq!(response, Err(Ctap1StatusCode::SW_INTERNAL_EXCEPTION));

        let attestation = set_batch_attestation(&mut env);
        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state).unwrap();
        assert_eq!(response[0], Ctap1Command::LEGACY_BYTE);
        assert_eq!(response[66], CBOR_CREDENTIAL_ID_SIZE as u8);
        let credential_source = env
            .key_store()
            .unwrap_credential(&response[67..67 + CBOR_CREDENTIAL_ID_SIZE], &application)
            .unwrap();
        assert!(credential_source.is_some());
        const CERT_START: usize = 67 + CBOR_CREDENTIAL_ID_SIZE;
        assert_eq!(
            &response[CERT_START..][..attestation.certificate.len()],
            &attestation.certificate
        );
    }

    #[test]
    fn test_process_register_bad_message() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let application = [0x0A; 32];
        let message = create_register_message(&application);
        let response =
            Ctap1Command::process_command(&mut env, &message[..message.len() - 1], &mut ctap_state);

        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_LENGTH));
    }

    #[test]
    fn test_process_register_without_up() {
        let application = [0x0A; 32];
        let message = create_register_message(&application);

        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        env.clock().advance(TOUCH_TIMEOUT_MS);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED));
    }

    #[test]
    fn test_process_version() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        // U2F VERSION is the only U2F command without command data, so on an
        // ISO 7816 transport it is sent as a case 2E request: an extended Le
        // with no Lc.
        let message = [
            Ctap1Command::CTAP1_CLA,
            Ctap1Command::U2F_VERSION,
            0x00,
            0x00,
            0x00,
            0x00,
            0x02,
        ];
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Ok(Vec::<u8>::from(U2F_VERSION_STRING)));
    }

    #[test]
    fn test_process_authenticate_check_only() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let message = create_authenticate_message(&application, Ctap1Flags::CheckOnly, &key_handle);

        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED));
    }

    #[test]
    fn test_process_authenticate_check_only_wrong_rp() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, mut application) = create_wrapped_credential(&mut env);
        application[0] ^= 0x01;
        let message = create_authenticate_message(&application, Ctap1Flags::CheckOnly, &key_handle);

        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_DATA));
    }

    #[test]
    fn test_process_authenticate_check_only_wrong_length() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let mut message = create_authenticate_message(
            &application,
            Ctap1Flags::DontEnforceUpAndSign,
            &key_handle,
        );

        message.push(0x00);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert!(response.is_ok());

        message.push(0x00);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert!(response.is_ok());

        // A 3-byte Le after the command data is not decodable: the 0x00 marker
        // of the extended Le is only allowed when Lc is absent (#565).
        message.push(0x00);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_LENGTH));

        message.push(0x00);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_LENGTH));
    }

    #[test]
    fn test_process_authenticate_check_only_wrong_cla() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let mut message =
            create_authenticate_message(&application, Ctap1Flags::CheckOnly, &key_handle);
        message[0] = 0xEE;

        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_CLA_INVALID));
    }

    #[test]
    fn test_process_authenticate_check_only_wrong_ins() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let mut message =
            create_authenticate_message(&application, Ctap1Flags::CheckOnly, &key_handle);
        message[1] = 0xEE;

        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_INS_INVALID));
    }

    #[test]
    fn test_process_authenticate_check_only_wrong_flags() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let mut message =
            create_authenticate_message(&application, Ctap1Flags::CheckOnly, &key_handle);
        message[2] = 0xEE;

        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_DATA));
    }

    fn check_signature_counter(env: &mut impl Env, response: &[u8; 4], signature_counter: u32) {
        if env.customization().use_signature_counter() {
            assert_eq!(u32::from_be_bytes(*response), signature_counter);
        } else {
            assert_eq!(response, &[0x00, 0x00, 0x00, 0x00]);
        }
    }

    #[test]
    fn test_process_authenticate_enforce() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let message =
            create_authenticate_message(&application, Ctap1Flags::EnforceUpAndSign, &key_handle);

        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state).unwrap();
        assert_eq!(response[0], 0x01);
        let global_signature_counter = env.persist().global_signature_counter().unwrap();
        check_signature_counter(
            &mut env,
            array_ref!(response, 1, 4),
            global_signature_counter,
        );
    }

    #[test]
    fn test_process_authenticate_dont_enforce() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let message = create_authenticate_message(
            &application,
            Ctap1Flags::DontEnforceUpAndSign,
            &key_handle,
        );

        env.clock().advance(TOUCH_TIMEOUT_MS);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state).unwrap();
        assert_eq!(response[0], 0x00);
        let global_signature_counter = env.persist().global_signature_counter().unwrap();
        check_signature_counter(
            &mut env,
            array_ref!(response, 1, 4),
            global_signature_counter,
        );
    }

    #[test]
    fn test_process_authenticate_disabled_signature_counter() {
        let mut env = TestEnv::default();
        env.customization_mut().set_use_signature_counter(false);
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let message =
            create_authenticate_message(&application, Ctap1Flags::EnforceUpAndSign, &key_handle);

        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state).unwrap();
        assert_eq!(response[0], 0x01);
        let global_signature_counter = env.persist().global_signature_counter().unwrap();
        check_signature_counter(
            &mut env,
            array_ref!(response, 1, 4),
            global_signature_counter,
        );
    }

    #[test]
    fn test_process_authenticate_bad_key_handle() {
        let application = [0x0A; 32];
        let key_handle = vec![0x00; CBOR_CREDENTIAL_ID_SIZE];
        let message =
            create_authenticate_message(&application, Ctap1Flags::EnforceUpAndSign, &key_handle);

        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        // An invalid key handle should be rejected without requesting user presence.
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_DATA));
        assert!(!ctap_state.u2f_up_state.is_up_needed(&mut env));

        // If user presence was already granted, an invalid key handle should not consume it.
        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_DATA));
        assert!(ctap_state.u2f_up_state.consume_up(&mut env));
    }

    #[test]
    fn test_process_authenticate_without_up() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let (key_handle, application) = create_wrapped_credential(&mut env);
        let message =
            create_authenticate_message(&application, Ctap1Flags::EnforceUpAndSign, &key_handle);

        ctap_state.u2f_up_state.consume_up(&mut env);
        ctap_state.u2f_up_state.grant_up(&mut env);
        env.clock().advance(TOUCH_TIMEOUT_MS);
        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED));
    }

    #[test]
    fn test_process_authenticate_cred_protect() {
        let mut env = TestEnv::default();
        env.user_presence()
            .set(|| panic!("Unexpected user presence check in CTAP1"));
        let mut ctap_state = CtapState::new(&mut env);

        let private_key = PrivateKey::new_ecdsa(&mut env).unwrap();
        let wrapped_private_key = private_key.to_cbor();
        let rp_id_hash = Sha::<TestEnv>::digest(b"example.com");
        let credential_source = CredentialSource {
            wrapped_private_key,
            rp_id_hash,
            cred_protect_policy: Some(CredentialProtectionPolicy::UserVerificationRequired),
            cred_blob: None,
        };
        let key_handle = env.key_store().wrap_credential(credential_source).unwrap();
        let message =
            create_authenticate_message(&rp_id_hash, Ctap1Flags::DontEnforceUpAndSign, &key_handle);

        let response = Ctap1Command::process_command(&mut env, &message, &mut ctap_state);
        assert_eq!(response, Err(Ctap1StatusCode::SW_WRONG_DATA));
    }
}
