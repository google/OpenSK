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

use crate::api::crypto::aes256::Aes256;
use crate::api::crypto::hmac256::Hmac256;
use crate::api::crypto::{AES_BLOCK_SIZE, HASH_SIZE};
use crate::api::persist::Persist;
use crate::ctap::crypto_wrapper::{aes256_cbc_decrypt, aes256_cbc_encrypt};
use crate::ctap::data_formats::CredentialProtectionPolicy;
use crate::ctap::secret::Secret;
use crate::ctap::status_code::{Ctap2StatusCode, CtapResult};
use crate::ctap::{cbor_read, cbor_write};
use crate::env::{AesKey, Env, Hmac};
use alloc::vec::Vec;
use core::convert::{TryFrom, TryInto};
use rand_core::Rng as _;
use sk_cbor as cbor;
use sk_cbor::{cbor_map_options, destructure_cbor_map};
use subtle::ConstantTimeEq;

// CBOR credential IDs consist of:
// - 1  byte : version number,
// - 16 bytes: initialization vector for AES-256-CBC,
// - encrypted block(s) of the padded key handle CBOR (multiple of 16 bytes),
// - 32 bytes: HMAC-SHA256 over everything else.
//
// Version 1 (0x01) pads payloads of 1..=191 bytes to a fixed 192-byte plaintext
// (total length: 241 bytes).
//
// Version 2 (0x02) is used when the CBOR payload exceeds 191 bytes (e.g. hardware-wrapped private
// keys) and uses PKCS#7 padding (1..=16 bytes) with no upper bound on length.
pub const CBOR_CREDENTIAL_ID_SIZE: usize = 241;
pub const CBOR_CREDENTIAL_ID_VERSION: u8 = 0x01;
pub const CBOR_CREDENTIAL_ID_V2_VERSION: u8 = 0x02;

const MAX_PADDING_LENGTH: u8 = 0xBF;
const MIN_CREDENTIAL_ID_SIZE: usize = 1 + AES_BLOCK_SIZE + AES_BLOCK_SIZE + HASH_SIZE;

/// Stored data for credentials.
#[derive(Clone, Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct CredentialSource {
    pub wrapped_private_key: cbor::Value,
    pub rp_id_hash: [u8; 32],
    pub cred_protect_policy: Option<CredentialProtectionPolicy>,
    pub cred_blob: Option<Vec<u8>>,
    pub third_party_payment: bool,
}

/// CBOR map keys for serialized credential IDs.
enum CredentialSourceField {
    PrivateKey = 0,
    RpIdHash = 1,
    CredProtectPolicy = 2,
    CredBlob = 3,
    ThirdPartyPayment = 4,
}

impl From<CredentialSourceField> for cbor::Value {
    fn from(field: CredentialSourceField) -> cbor::Value {
        (field as u64).into()
    }
}

/// Provides storage for secret keys.
pub trait KeyStore {
    /// Initializes the key store (if needed).
    ///
    /// This function should be a no-op if the key store is already initialized.
    fn init(&mut self) -> Result<(), Error>;

    /// Encodes a credential as a binary string.
    ///
    /// The output is encrypted and authenticated. Since the wrapped credentials are passed to the
    /// relying party, the choice for credential wrapping impacts privacy. Looking at their size and
    /// structure, a relying party can guess the authenticator model that produced it.
    ///
    /// A credential ID that imitates the default needs the following structure:
    /// - For payloads up to 191 bytes, the length is [`CBOR_CREDENTIAL_ID_SIZE`] and the first byte
    ///   is [`CBOR_CREDENTIAL_ID_VERSION`]. Larger payloads use [`CBOR_CREDENTIAL_ID_V2_VERSION`]
    ///   with PKCS#7 padding.
    /// - All other bytes appear to be drawn from a uniform random distribution.
    ///
    /// Without attestation, a relying party can't distinguish such credentials from other OpenSK
    /// implementations.
    fn wrap_credential(&mut self, credential: CredentialSource) -> Result<Vec<u8>, Error>;

    /// Decodes the credential.
    ///
    /// Returns None if the data was not created by this authenticator.
    fn unwrap_credential(
        &mut self,
        bytes: &[u8],
        rp_id_hash: &[u8],
    ) -> Result<Option<CredentialSource>, Error>;

    /// Returns the key for the CredRandom feature.
    fn cred_random(&mut self, has_uv: bool) -> Result<Secret<[u8; 32]>, Error>;

    /// Returns whether a PIN is set.
    fn has_pin(&mut self) -> CtapResult<bool>;

    /// Checks whether a candidate PIN hash matches the stored PIN hash.
    fn verify_pin_hash(&mut self, candidate: &[u8; 16]) -> CtapResult<bool>;

    /// Stores a new PIN hash and its length in Unicode code points.
    fn store_pin(&mut self, pin_hash: &[u8; 16], code_point_length: u8) -> CtapResult<()>;

    /// Resets the key store.
    fn reset(&mut self) -> Result<(), Error>;
}

/// Key store errors.
///
/// They are deliberately indistinguishable to avoid leaking information.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error;

/// Implements a default key store using the environment rng and store.
pub trait Helper: Env {}

impl<T: Helper> KeyStore for T {
    fn init(&mut self) -> Result<(), Error> {
        Ok(())
    }

    /// Encrypts the given credential source data into a credential ID.
    ///
    /// Other information, such as a user name, are not stored. Since encrypted credential IDs are
    /// stored server-side, this information is already available (unencrypted).
    fn wrap_credential(&mut self, credential: CredentialSource) -> Result<Vec<u8>, Error> {
        let mut payload = Vec::new();
        let third_party_payment = credential.third_party_payment.then_some(true);
        let cbor = cbor_map_options! {
          CredentialSourceField::PrivateKey => credential.wrapped_private_key,
          CredentialSourceField::RpIdHash => credential.rp_id_hash,
          CredentialSourceField::CredProtectPolicy => credential.cred_protect_policy,
          CredentialSourceField::CredBlob => credential.cred_blob,
          CredentialSourceField::ThirdPartyPayment => third_party_payment,
        };
        cbor_write(cbor, &mut payload).map_err(|_| Error)?;
        let version = if payload.len() <= MAX_PADDING_LENGTH as usize {
            add_padding(&mut payload)?;
            CBOR_CREDENTIAL_ID_VERSION
        } else {
            add_padding_v2(&mut payload)?;
            CBOR_CREDENTIAL_ID_V2_VERSION
        };
        let master_keys = get_master_keys(self)?;
        let aes_key = AesKey::<T>::new(&master_keys.encryption);
        let encrypted_payload =
            aes256_cbc_encrypt::<T>(self.rng(), &aes_key, &payload, true).map_err(|_| Error)?;
        let mut credential_id = encrypted_payload;
        credential_id.insert(0, version);

        let mut id_hmac = [0; HASH_SIZE];
        Hmac::<T>::mac(
            &master_keys.authentication,
            &credential_id[..],
            &mut id_hmac,
        );
        credential_id.extend(&id_hmac);
        Ok(credential_id)
    }

    /// Decrypts the given credential ID, populating only the recorded fields.
    ///
    /// Returns None if
    /// - the format does not match any known versions, or
    /// - the HMAC test fails.
    ///
    /// Credential IDs consist of:
    /// -   1 byte : version number,
    /// -  16 bytes: initialization vector for AES-256-CBC,
    /// -   N bytes: encrypted CBOR-encoded credential source fields (192 bytes for v1;
    ///     PKCS#7-padded multiple of 16 bytes for v2),
    /// -  32 bytes: HMAC-SHA256 over everything else.
    fn unwrap_credential(
        &mut self,
        bytes: &[u8],
        rp_id_hash: &[u8],
    ) -> Result<Option<CredentialSource>, Error> {
        if bytes.len() < MIN_CREDENTIAL_ID_SIZE {
            return Ok(None);
        }
        let hmac_message_size = bytes.len() - HASH_SIZE;
        let master_keys = get_master_keys(self)?;
        if !Hmac::<T>::verify(
            &master_keys.authentication,
            &bytes[..hmac_message_size],
            array_ref![bytes, hmac_message_size, 32],
        ) {
            return Ok(None);
        }

        let encrypted = &bytes[1..hmac_message_size];
        let credential_source = match bytes[0] {
            CBOR_CREDENTIAL_ID_VERSION => {
                if bytes.len() != CBOR_CREDENTIAL_ID_SIZE {
                    return Ok(None);
                }
                decrypt_cbor_credential_id::<T>(&master_keys.encryption, encrypted, remove_padding)?
            }
            CBOR_CREDENTIAL_ID_V2_VERSION => {
                if !encrypted.len().is_multiple_of(AES_BLOCK_SIZE) {
                    return Ok(None);
                }
                decrypt_cbor_credential_id::<T>(
                    &master_keys.encryption,
                    encrypted,
                    remove_padding_v2,
                )?
            }
            _ => return Ok(None),
        };

        if let Some(credential_source) = &credential_source
            && rp_id_hash != credential_source.rp_id_hash
        {
            return Ok(None);
        }
        Ok(credential_source)
    }

    fn cred_random(&mut self, has_uv: bool) -> Result<Secret<[u8; 32]>, Error> {
        Ok(get_master_keys(self)?.cred_random[has_uv as usize].clone())
    }

    fn has_pin(&mut self) -> CtapResult<bool> {
        Ok(self.persist().pin_hash()?.is_some())
    }

    fn verify_pin_hash(&mut self, candidate: &[u8; 16]) -> CtapResult<bool> {
        let stored = self
            .persist()
            .pin_hash()?
            .ok_or(Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED)?;
        Ok(bool::from(stored.ct_eq(candidate)))
    }

    fn store_pin(&mut self, pin_hash: &[u8; 16], code_point_length: u8) -> CtapResult<()> {
        self.persist().set_pin(pin_hash, code_point_length)
    }

    fn reset(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Wrapper for master keys.
struct MasterKeys {
    /// Master encryption key.
    encryption: Secret<[u8; 32]>,

    /// Master authentication key.
    authentication: Secret<[u8; 32]>,

    /// Cred random keys (without and with UV in that order).
    cred_random: [Secret<[u8; 32]>; 2],
}

fn get_master_keys(env: &mut impl Env) -> Result<MasterKeys, Error> {
    let master_keys = match env.persist().key_store_bytes()? {
        Some(x) if x.len() == 128 => x,
        Some(_) => return Err(Error),
        None => {
            let mut master_keys = Secret::new(128);
            env.rng().fill_bytes(&mut master_keys);
            env.persist().write_key_store_bytes(&master_keys)?;
            master_keys
        }
    };
    let mut encryption: Secret<[u8; 32]> = Secret::default();
    encryption.copy_from_slice(array_ref![master_keys, 0, 32]);
    let mut authentication: Secret<[u8; 32]> = Secret::default();
    authentication.copy_from_slice(array_ref![master_keys, 32, 32]);
    let mut cred_random_no_uv: Secret<[u8; 32]> = Secret::default();
    cred_random_no_uv.copy_from_slice(array_ref![master_keys, 64, 32]);
    let mut cred_random_with_uv: Secret<[u8; 32]> = Secret::default();
    cred_random_with_uv.copy_from_slice(array_ref![master_keys, 96, 32]);
    Ok(MasterKeys {
        encryption,
        authentication,
        cred_random: [cred_random_no_uv, cred_random_with_uv],
    })
}

/// Pad data to MAX_PADDING_LENGTH+1 (192) bytes using PKCS padding scheme.
///
/// Let N = 192 - data.len(), the PKCS padding scheme would pad N bytes of N after the data.
fn add_padding(data: &mut Vec<u8>) -> Result<(), Error> {
    // The data should be between 1 to MAX_PADDING_LENGTH bytes for the padding scheme to be valid.
    if data.is_empty() || data.len() > MAX_PADDING_LENGTH as usize {
        return Err(Error);
    }
    let pad_length = MAX_PADDING_LENGTH - (data.len() as u8 - 1);
    data.extend(core::iter::repeat_n(pad_length, pad_length as usize));
    Ok(())
}

fn remove_padding(data: &[u8]) -> Result<&[u8], Error> {
    if data.len() != MAX_PADDING_LENGTH as usize + 1 {
        // This is an internal error instead of corrupted credential ID which we should just ignore because
        // we've already checked that the HMAC matched.
        return Err(Error);
    }
    let pad_length = *data.last().unwrap();
    if pad_length == 0 || pad_length > MAX_PADDING_LENGTH {
        return Err(Error);
    }
    if !data[(data.len() - pad_length as usize)..]
        .iter()
        .all(|x| *x == pad_length)
    {
        return Err(Error);
    }
    Ok(&data[..data.len() - pad_length as usize])
}

/// Pad data to a multiple of AES_BLOCK_SIZE bytes using PKCS#7.
fn add_padding_v2(data: &mut Vec<u8>) -> Result<(), Error> {
    if data.is_empty() {
        return Err(Error);
    }
    let pad_length = (AES_BLOCK_SIZE - (data.len() % AES_BLOCK_SIZE)) as u8;
    data.extend(core::iter::repeat_n(pad_length, pad_length as usize));
    Ok(())
}

fn remove_padding_v2(data: &[u8]) -> Result<&[u8], Error> {
    if data.is_empty() || !data.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(Error);
    }
    let pad_length = *data.last().unwrap();
    if pad_length == 0 || pad_length as usize > AES_BLOCK_SIZE || pad_length as usize >= data.len()
    {
        return Err(Error);
    }
    if !data[(data.len() - pad_length as usize)..]
        .iter()
        .all(|x| *x == pad_length)
    {
        return Err(Error);
    }
    Ok(&data[..data.len() - pad_length as usize])
}

fn decrypt_cbor_credential_id<E: Env>(
    encryption_key_bytes: &[u8; 32],
    bytes: &[u8],
    unpad: fn(&[u8]) -> Result<&[u8], Error>,
) -> Result<Option<CredentialSource>, Error> {
    let aes_key = AesKey::<E>::new(encryption_key_bytes);
    let plaintext = aes256_cbc_decrypt::<E>(&aes_key, bytes, true).map_err(|_| Error)?;
    let unpadded = unpad(&plaintext)?;

    let cbor_credential_source = cbor_read(unpadded).map_err(|_| Error)?;
    destructure_cbor_map! {
      let {
          CredentialSourceField::PrivateKey => wrapped_private_key,
          CredentialSourceField::RpIdHash => rp_id_hash,
          CredentialSourceField::CredProtectPolicy => cred_protect_policy,
          CredentialSourceField::CredBlob => cred_blob,
          CredentialSourceField::ThirdPartyPayment => third_party_payment,
      } = extract_map(cbor_credential_source)?;
    }
    Ok(match (wrapped_private_key, rp_id_hash) {
        (Some(wrapped_private_key), Some(rp_id_hash)) => {
            let rp_id_hash = extract_byte_string(rp_id_hash)?;
            if rp_id_hash.len() != 32 {
                return Err(Error);
            }
            let cred_protect_policy = cred_protect_policy
                .map(CredentialProtectionPolicy::try_from)
                .transpose()
                .map_err(|_| Error)?;
            let cred_blob = cred_blob.map(extract_byte_string).transpose()?;
            let third_party_payment = third_party_payment
                .map(extract_bool)
                .transpose()?
                .unwrap_or(false);
            Some(CredentialSource {
                wrapped_private_key,
                rp_id_hash: rp_id_hash.try_into().unwrap(),
                cred_protect_policy,
                cred_blob,
                third_party_payment,
            })
        }
        _ => None,
    })
}

fn extract_byte_string(cbor_value: cbor::Value) -> Result<Vec<u8>, Error> {
    cbor_value.extract_byte_string().ok_or(Error)
}

fn extract_bool(cbor_value: cbor::Value) -> Result<bool, Error> {
    cbor_value.extract_bool().ok_or(Error)
}

fn extract_map(cbor_value: cbor::Value) -> Result<Vec<(cbor::Value, cbor::Value)>, Error> {
    cbor_value.extract_map().ok_or(Error)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::api::customization::Customization;
    use crate::api::private_key::PrivateKey;
    use crate::ctap::data_formats::SignatureAlgorithm;
    use crate::env::test::TestEnv;

    const UNSUPPORTED_CREDENTIAL_ID_VERSION: u8 = 0x80;

    fn generate_credential_source(
        env: &mut TestEnv,
        signature_algorithm: SignatureAlgorithm,
    ) -> CredentialSource {
        let private_key = PrivateKey::new(env, signature_algorithm).unwrap();
        CredentialSource {
            wrapped_private_key: private_key.to_cbor(),
            rp_id_hash: [0x55; 32],
            cred_protect_policy: Some(CredentialProtectionPolicy::UserVerificationOptional),
            cred_blob: Some(vec![0xAA; 32]),
            third_party_payment: false,
        }
    }

    #[test]
    fn test_key_store() {
        let mut env = TestEnv::default();

        // Master keys are well-defined and stable.
        let cred_random_no_uv = env.key_store().cred_random(false).unwrap();
        let cred_random_with_uv = env.key_store().cred_random(true).unwrap();
        assert_eq!(
            &env.key_store().cred_random(false).unwrap(),
            &cred_random_no_uv
        );
        assert_eq!(
            &env.key_store().cred_random(true).unwrap(),
            &cred_random_with_uv
        );

        assert_eq!(crate::ctap::reset(&mut env), Ok(()));
        assert_ne!(
            &env.key_store().cred_random(false).unwrap(),
            &cred_random_no_uv
        );
        assert_ne!(
            &env.key_store().cred_random(true).unwrap(),
            &cred_random_with_uv
        );
    }

    #[test]
    fn test_pin_storage_and_verification() {
        let mut env = TestEnv::default();
        let key_store = env.key_store();
        assert_eq!(key_store.has_pin(), Ok(false));
        key_store.store_pin(&[1; 16], 4).unwrap();
        assert_eq!(key_store.has_pin(), Ok(true));
        assert_eq!(key_store.verify_pin_hash(&[1; 16]), Ok(true));
        for index in 0..16 {
            let mut candidate = [1; 16];
            candidate[index] ^= 1;
            assert_eq!(key_store.verify_pin_hash(&candidate), Ok(false));
        }
        key_store.store_pin(&[2; 16], 6).unwrap();
        assert_eq!(key_store.verify_pin_hash(&[1; 16]), Ok(false));
        assert_eq!(key_store.verify_pin_hash(&[2; 16]), Ok(true));
        crate::ctap::reset(&mut env).unwrap();
        assert_eq!(env.key_store().has_pin(), Ok(false));
    }

    fn test_wrap_unwrap_credential(signature_algorithm: SignatureAlgorithm) {
        let mut env = TestEnv::default();
        let credential_source = generate_credential_source(&mut env, signature_algorithm);
        let credential_id = env
            .key_store()
            .wrap_credential(credential_source.clone())
            .unwrap();
        let unwrapped = env
            .key_store()
            .unwrap_credential(&credential_id, &[0x55; 32])
            .unwrap()
            .unwrap();
        assert_eq!(credential_source, unwrapped);
    }

    #[test]
    fn test_wrap_unwrap_credential_ecdsa() {
        test_wrap_unwrap_credential(SignatureAlgorithm::Es256);
    }

    #[test]
    #[cfg(feature = "es384")]
    fn test_wrap_unwrap_credential_es384() {
        test_wrap_unwrap_credential(SignatureAlgorithm::Es384);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_wrap_unwrap_credential_ed25519() {
        test_wrap_unwrap_credential(SignatureAlgorithm::Eddsa);
    }

    fn test_wrap_unwrap_credential_bad_version(signature_algorithm: SignatureAlgorithm) {
        let mut env = TestEnv::default();
        let credential_source = generate_credential_source(&mut env, signature_algorithm);
        let mut credential_id = env.key_store().wrap_credential(credential_source).unwrap();
        credential_id[0] = UNSUPPORTED_CREDENTIAL_ID_VERSION;
        // Override the HMAC to pass the check.
        credential_id.truncate(&credential_id.len() - 32);
        let hmac_key = get_master_keys(&mut env).unwrap().authentication;
        let mut id_hmac = [0; HASH_SIZE];
        Hmac::<TestEnv>::mac(&hmac_key, &credential_id[..], &mut id_hmac);
        credential_id.extend(&id_hmac);
        let unwrapped = env
            .key_store()
            .unwrap_credential(&credential_id, &[0x55; 32]);
        assert_eq!(unwrapped, Ok(None));
    }

    #[test]
    fn test_wrap_unwrap_credential_bad_version_ecdsa() {
        test_wrap_unwrap_credential_bad_version(SignatureAlgorithm::Es256);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_wrap_unwrap_credential_bad_version_ed25519() {
        test_wrap_unwrap_credential_bad_version(SignatureAlgorithm::Eddsa);
    }

    fn test_wrap_unwrap_credential_bad_hmac(signature_algorithm: SignatureAlgorithm) {
        let mut env = TestEnv::default();
        let credential_source = generate_credential_source(&mut env, signature_algorithm);
        let mut credential_id = env.key_store().wrap_credential(credential_source).unwrap();
        let hmac_byte_index = credential_id.len() - 1;
        credential_id[hmac_byte_index] ^= 0x01;
        let unwrapped = env
            .key_store()
            .unwrap_credential(&credential_id, &[0x55; 32]);
        assert_eq!(unwrapped, Ok(None));
    }

    #[test]
    fn test_wrap_unwrap_credential_bad_hmac_ecdsa() {
        test_wrap_unwrap_credential_bad_hmac(SignatureAlgorithm::Es256);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_wrap_unwrap_credential_bad_hmac_ed25519() {
        test_wrap_unwrap_credential_bad_hmac(SignatureAlgorithm::Eddsa);
    }

    fn test_wrap_unwrap_credential_missing_blocks(signature_algorithm: SignatureAlgorithm) {
        let mut env = TestEnv::default();
        let credential_source = generate_credential_source(&mut env, signature_algorithm);
        let credential_id = env.key_store().wrap_credential(credential_source).unwrap();
        for length in (1..CBOR_CREDENTIAL_ID_SIZE).step_by(16) {
            let unwrapped = env
                .key_store()
                .unwrap_credential(&credential_id[..length], &[0x55; 32]);
            assert_eq!(unwrapped, Ok(None));
        }
    }

    #[test]
    fn test_wrap_unwrap_credential_missing_blocks_ecdsa() {
        test_wrap_unwrap_credential_missing_blocks(SignatureAlgorithm::Es256);
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn test_wrap_unwrap_credential_missing_blocks_ed25519() {
        test_wrap_unwrap_credential_missing_blocks(SignatureAlgorithm::Eddsa);
    }

    #[test]
    fn test_wrap_credential_size() {
        let mut env = TestEnv::default();
        let credential_source = generate_credential_source(&mut env, SignatureAlgorithm::Es256);
        let credential_id = env.key_store().wrap_credential(credential_source).unwrap();
        assert_eq!(credential_id.len(), CBOR_CREDENTIAL_ID_SIZE);
    }

    #[test]
    fn test_wrap_credential_max_size() {
        // The CBOR encoding length is variadic and depends on size of fields. Ensure that contents
        // still fit into the padded size when we use maximum length entries.
        check_wrap_credential_max_size(SignatureAlgorithm::Es256);
        #[cfg(feature = "es384")]
        check_wrap_credential_max_size(SignatureAlgorithm::Es384);
    }

    fn check_wrap_credential_max_size(algorithm: SignatureAlgorithm) {
        let mut env = TestEnv::default();
        let mut source = generate_credential_source(&mut env, algorithm);
        // The largest credBlob permitted by Customization.
        source.cred_blob = Some(vec![0xAA; 64]);
        let id = env.key_store().wrap_credential(source.clone()).unwrap();
        assert_eq!(id.len(), CBOR_CREDENTIAL_ID_SIZE);
        assert_eq!(id[0], CBOR_CREDENTIAL_ID_VERSION);
        assert_eq!(
            env.key_store().unwrap_credential(&id, &source.rp_id_hash),
            Ok(Some(source))
        );
    }

    fn credential_source_with_wrapped_key_len(
        alg: i64,
        key_len: usize,
        cred_blob: Option<Vec<u8>>,
        cred_protect_policy: Option<CredentialProtectionPolicy>,
    ) -> CredentialSource {
        CredentialSource {
            wrapped_private_key: cbor::cbor_array![
                cbor::cbor_int!(alg),
                cbor::cbor_bytes!(vec![0x42; key_len])
            ],
            rp_id_hash: [0x55; 32],
            cred_protect_policy,
            cred_blob,
            third_party_payment: false,
        }
    }

    fn cbor_payload_len(source: &CredentialSource) -> usize {
        let mut payload = Vec::new();
        let cbor = cbor_map_options! {
            CredentialSourceField::PrivateKey => source.wrapped_private_key.clone(),
            CredentialSourceField::RpIdHash => source.rp_id_hash,
            CredentialSourceField::CredProtectPolicy => source.cred_protect_policy,
            CredentialSourceField::CredBlob => source.cred_blob.clone(),
        };
        cbor_write(cbor, &mut payload).unwrap();
        payload.len()
    }

    fn reauthenticate(env: &mut TestEnv, credential_id: &mut Vec<u8>) {
        let hmac_key = get_master_keys(env).unwrap().authentication;
        let mut id_hmac = [0; HASH_SIZE];
        Hmac::<TestEnv>::mac(&hmac_key, &credential_id[..], &mut id_hmac);
        credential_id.extend(&id_hmac);
    }

    #[test]
    fn test_wrap_unwrap_credential_v2() {
        let mut env = TestEnv::default();
        // OpenTitan P-256 and Ed25519 (120 bytes) hardware-wrapped keys without credBlob fit in v1.
        for alg in [-7, -8] {
            let source = credential_source_with_wrapped_key_len(alg, 120, None, None);
            let id = env.key_store().wrap_credential(source.clone()).unwrap();
            assert_eq!(id[0], CBOR_CREDENTIAL_ID_VERSION);
            assert_eq!(id.len(), CBOR_CREDENTIAL_ID_SIZE);
            assert_eq!(
                env.key_store().unwrap_credential(&id, &source.rp_id_hash),
                Ok(Some(source))
            );
        }

        // OpenTitan P-256/Ed25519 (120 bytes) with max credBlob + credProtect, OpenTitan P-384
        // (152 bytes) minimal and with max credBlob + credProtect, and a PQC-sized wrapped key.
        let cases = [
            credential_source_with_wrapped_key_len(
                -7,
                120,
                Some(vec![0xAA; 64]),
                Some(CredentialProtectionPolicy::UserVerificationRequired),
            ),
            credential_source_with_wrapped_key_len(
                -8,
                120,
                Some(vec![0xAA; 64]),
                Some(CredentialProtectionPolicy::UserVerificationRequired),
            ),
            credential_source_with_wrapped_key_len(-35, 152, None, None),
            credential_source_with_wrapped_key_len(
                -35,
                152,
                Some(vec![0xAA; 64]),
                Some(CredentialProtectionPolicy::UserVerificationRequired),
            ),
            credential_source_with_wrapped_key_len(-7, 4096, None, None),
        ];
        for source in cases {
            let id = env.key_store().wrap_credential(source.clone()).unwrap();
            assert_eq!(id[0], CBOR_CREDENTIAL_ID_V2_VERSION);
            assert!(id.len() > CBOR_CREDENTIAL_ID_SIZE);
            assert_eq!(
                env.key_store().unwrap_credential(&id, &source.rp_id_hash),
                Ok(Some(source.clone()))
            );
            // Wrong rp_id_hash must return None.
            assert_eq!(
                env.key_store().unwrap_credential(&id, &[0x66; 32]),
                Ok(None)
            );

            // Bad HMAC must return None.
            let mut bad_hmac = id.clone();
            *bad_hmac.last_mut().unwrap() ^= 0x01;
            assert_eq!(
                env.key_store()
                    .unwrap_credential(&bad_hmac, &source.rp_id_hash),
                Ok(None)
            );

            // Truncated IDs must return None.
            for length in (1..id.len()).step_by(16) {
                assert_eq!(
                    env.key_store()
                        .unwrap_credential(&id[..length], &source.rp_id_hash),
                    Ok(None)
                );
            }

            // Valid HMAC with non-block-aligned v2 length must return None.
            let mut misaligned = id[..id.len() - HASH_SIZE - 1].to_vec();
            reauthenticate(&mut env, &mut misaligned);
            assert_eq!(
                env.key_store()
                    .unwrap_credential(&misaligned, &source.rp_id_hash),
                Ok(None)
            );

            // Valid HMAC with v1 version byte at non-v1 length must return None.
            let mut wrong_v1_len = id[..id.len() - HASH_SIZE].to_vec();
            wrong_v1_len[0] = CBOR_CREDENTIAL_ID_VERSION;
            reauthenticate(&mut env, &mut wrong_v1_len);
            assert_eq!(
                env.key_store()
                    .unwrap_credential(&wrong_v1_len, &source.rp_id_hash),
                Ok(None)
            );
        }
    }

    #[test]
    fn test_wrap_credential_v1_v2_boundaries() {
        let mut env = TestEnv::default();

        // Payload == 191 bytes -> v1 (241 bytes).
        let source_191 = credential_source_with_wrapped_key_len(-7, 150, None, None);
        assert_eq!(cbor_payload_len(&source_191), MAX_PADDING_LENGTH as usize);
        let id_191 = env.key_store().wrap_credential(source_191.clone()).unwrap();
        assert_eq!(id_191[0], CBOR_CREDENTIAL_ID_VERSION);
        assert_eq!(id_191.len(), CBOR_CREDENTIAL_ID_SIZE);
        assert_eq!(
            env.key_store().unwrap_credential(&id_191, &[0x55; 32]),
            Ok(Some(source_191))
        );

        // Payload == 192 bytes -> v2 (1 + 16 + 208 + 32 = 257 bytes).
        let source_192 = credential_source_with_wrapped_key_len(-7, 151, None, None);
        assert_eq!(
            cbor_payload_len(&source_192),
            MAX_PADDING_LENGTH as usize + 1
        );
        let id_192 = env.key_store().wrap_credential(source_192.clone()).unwrap();
        assert_eq!(id_192[0], CBOR_CREDENTIAL_ID_V2_VERSION);
        assert_eq!(id_192.len(), 1 + AES_BLOCK_SIZE + 208 + HASH_SIZE);
        assert_eq!(
            env.key_store().unwrap_credential(&id_192, &[0x55; 32]),
            Ok(Some(source_192))
        );

        // Large payload (e.g. PQC-sized wrapped key) -> unbounded v2.
        let source_large = credential_source_with_wrapped_key_len(-7, 4096, None, None);
        let payload_len = cbor_payload_len(&source_large);
        let padded_len = payload_len + (AES_BLOCK_SIZE - payload_len % AES_BLOCK_SIZE);
        let id_large = env
            .key_store()
            .wrap_credential(source_large.clone())
            .unwrap();
        assert_eq!(id_large[0], CBOR_CREDENTIAL_ID_V2_VERSION);
        assert_eq!(id_large.len(), 1 + AES_BLOCK_SIZE + padded_len + HASH_SIZE);
        assert_eq!(
            env.key_store().unwrap_credential(&id_large, &[0x55; 32]),
            Ok(Some(source_large))
        );
    }

    #[test]
    fn test_padding_v2() {
        let mut empty = Vec::new();
        assert_eq!(add_padding_v2(&mut empty), Err(Error));

        for len in [1, 15, 16, 17, 191, 192, 512, 4096, 4097] {
            let input = vec![0x5A; len];
            let mut padded = input.clone();
            add_padding_v2(&mut padded).unwrap();
            assert!(padded.len().is_multiple_of(AES_BLOCK_SIZE));
            assert_eq!(padded.len(), len + (AES_BLOCK_SIZE - len % AES_BLOCK_SIZE));
            assert_eq!(remove_padding_v2(&padded).unwrap(), input.as_slice());
        }

        // Invalid inputs to remove_padding_v2.
        assert_eq!(remove_padding_v2(&[]), Err(Error));
        assert_eq!(remove_padding_v2(&[1; AES_BLOCK_SIZE - 1]), Err(Error));
        // Pad byte 0.
        assert_eq!(remove_padding_v2(&[0; AES_BLOCK_SIZE]), Err(Error));
        // Pad byte > AES_BLOCK_SIZE.
        assert_eq!(
            remove_padding_v2(&[AES_BLOCK_SIZE as u8 + 1; 2 * AES_BLOCK_SIZE]),
            Err(Error)
        );
        // Full-block padding with no payload bytes.
        assert_eq!(
            remove_padding_v2(&[AES_BLOCK_SIZE as u8; AES_BLOCK_SIZE]),
            Err(Error)
        );
        // Mismatched padding byte.
        let mut bad_pad = vec![0x5A; AES_BLOCK_SIZE];
        bad_pad[AES_BLOCK_SIZE - 2] = 0x01;
        bad_pad[AES_BLOCK_SIZE - 1] = 0x02;
        assert_eq!(remove_padding_v2(&bad_pad), Err(Error));
    }

    #[test]
    fn test_wrap_unwrap_credential_third_party_payment() {
        let mut env = TestEnv::default();
        let mut credential_source = generate_credential_source(&mut env, SignatureAlgorithm::Es256);
        credential_source.cred_blob = Some(vec![0xAA; env.customization().max_cred_blob_length()]);
        credential_source.third_party_payment = true;
        let credential_id = env
            .key_store()
            .wrap_credential(credential_source.clone())
            .unwrap();
        let unwrapped = env
            .key_store()
            .unwrap_credential(&credential_id, &[0x55; 32])
            .unwrap();
        assert_eq!(unwrapped, Some(credential_source));
    }
}
