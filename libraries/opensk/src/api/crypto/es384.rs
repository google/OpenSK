// Copyright 2026 Google LLC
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

use super::ec_signing::{EcPublicKey, EcSecretKey, EcSignature, Ecdsa, Error};
use crate::api::rng::Rng;
use alloc::vec::Vec;
use p384::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer};
use p384::elliptic_curve::Generate;

/// Software ES384 provider for the native applet and host environment.
pub struct SoftwareEs384;

impl Ecdsa<48> for SoftwareEs384 {
    type SecretKey = SigningKey;
    type PublicKey = VerifyingKey;
    type Signature = Signature;
}

impl EcSecretKey<48> for SigningKey {
    type PublicKey = VerifyingKey;
    type Signature = Signature;

    fn random(rng: &mut impl Rng) -> Result<Self, Error> {
        #[cfg(test)]
        if super::software_crypto::FAIL_KEY_GENERATION.get() {
            return Err(Error);
        }
        Ok(SigningKey::generate_from_rng(rng))
    }

    fn public_key(&self) -> VerifyingKey {
        *self.verifying_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        #[cfg(test)]
        if super::software_crypto::FAIL_SIGNING.get() {
            return Err(Error);
        }
        // CTAP has appended the client-provided SHA-256 digest. The ES384 signer
        // hashes the complete message with SHA-384.
        self.try_sign(message).map_err(|_| Error)
    }

    fn export(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }

    fn import(bytes: &[u8]) -> Option<Self> {
        SigningKey::from_bytes(bytes.try_into().ok()?).ok()
    }
}

impl EcPublicKey<48> for VerifyingKey {
    type Signature = Signature;

    fn to_coordinates(&self, x: &mut [u8; 48], y: &mut [u8; 48]) {
        let point = self.to_sec1_point(false);
        x.copy_from_slice(point.x().unwrap());
        y.copy_from_slice(point.y().unwrap());
    }
}

impl EcSignature for Signature {
    fn to_der(&self) -> Vec<u8> {
        self.to_der().as_bytes().to_vec()
    }
}
