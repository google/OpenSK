// Copyright 2024 Google LLC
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

use alloc::vec::Vec;

use opensk::api::crypto::EC_FIELD_SIZE;
#[cfg(feature = "es384")]
use opensk::api::crypto::EC_P384_FIELD_SIZE;
use opensk::api::crypto::ec_signing::Error;
use opensk::api::crypto::ec_signing::{EcPublicKey, EcSecretKey, EcSignature, Ecdsa};
use opensk::api::rng::Rng;
#[cfg(feature = "es384")]
use wasefire::crypto::ecdsa::P384;
use wasefire::crypto::ecdsa::{Curve, P256, Private, Public};

use crate::env::WasefireEnv;

impl Ecdsa<EC_FIELD_SIZE> for WasefireEnv {
    type SecretKey = SecretKey<P256>;
    type PublicKey = PublicKey<P256>;
    type Signature = Signature<EC_FIELD_SIZE>;
}

#[cfg(feature = "es384")]
impl Ecdsa<EC_P384_FIELD_SIZE> for WasefireEnv {
    type SecretKey = SecretKey<P384>;
    type PublicKey = PublicKey<P384>;
    type Signature = Signature<EC_P384_FIELD_SIZE>;
}

pub(crate) trait CurveExt<const N: usize>: Curve {}

impl CurveExt<EC_FIELD_SIZE> for P256 {}

#[cfg(feature = "es384")]
impl CurveExt<EC_P384_FIELD_SIZE> for P384 {}

pub(crate) struct SecretKey<C: Curve>(Private<C>);
pub(crate) struct PublicKey<C: Curve>(Public<C>);
pub(crate) struct Signature<const N: usize> {
    r: [u8; N],
    s: [u8; N],
}

impl<const N: usize, C: CurveExt<N>> EcSecretKey<N> for SecretKey<C> {
    type PublicKey = PublicKey<C>;
    type Signature = Signature<N>;

    fn random(_rng: &mut impl Rng) -> Result<Self, Error> {
        // TODO: Use the rng argument.
        Private::generate().map(SecretKey).map_err(|_| Error)
    }

    fn public_key(&self) -> Self::PublicKey {
        PublicKey(self.0.public().unwrap())
    }

    fn sign(&self, message: &[u8]) -> Result<Self::Signature, Error> {
        let mut signature = Signature {
            r: [0; N],
            s: [0; N],
        };
        self.0
            .sign(message, &mut signature.r, &mut signature.s)
            .map_err(|_| Error)?;
        Ok(signature)
    }

    fn export(&self) -> Vec<u8> {
        self.0.export().unwrap().into_vec()
    }

    fn import(bytes: &[u8]) -> Option<Self> {
        Some(SecretKey(Private::import(bytes).ok()?))
    }
}

impl<const N: usize, C: CurveExt<N>> EcPublicKey<N> for PublicKey<C> {
    type Signature = Signature<N>;

    fn to_coordinates(&self, x: &mut [u8; N], y: &mut [u8; N]) {
        self.0.export(x, y).unwrap();
    }
}

impl<const N: usize> EcSignature for Signature<N> {
    fn to_der(&self) -> Vec<u8> {
        // Short-form DER lengths require the SEQUENCE payload (<= 2 * (2 + N + 1)) to fit in 7 bits.
        const { assert!(N <= 60) };
        let r = der_int(&self.r);
        let s = der_int(&self.s);
        let len = 2 + r.len() + 2 + s.len();
        let mut der = Vec::with_capacity(2 + len);
        der.extend([0x30, len as u8]); // seq
        der.extend([0x02, r.len() as u8]); // int
        der.extend(r);
        der.extend([0x02, s.len() as u8]); // int
        der.extend(s);
        der
    }
}

fn der_int(x: &[u8]) -> Vec<u8> {
    let i = x.iter().position(|&x| x != 0).unwrap_or(x.len());
    let mut r = Vec::new();
    if x.get(i).is_none_or(|x| x & 0x80 != 0) {
        r.push(0);
    }
    r.extend_from_slice(&x[i..]);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_int_ok() {
        #[track_caller]
        fn test(x: &[u8], r: &[u8]) {
            assert_eq!(der_int(x), r);
        }
        test(&[0; 32], &[0]);
        test(
            b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01",
            &[1],
        );
        test(
            b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x7f",
            &[0x7f],
        );
        test(
            b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x80",
            &[0, 0x80],
        );
        test(
            b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\xff",
            &[0, 0xff],
        );
        test(
            b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        );
        test(
            b"\xff\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            b"\0\xff\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        );
        test(&[0; 48], &[0]);
        let mut max48 = [0u8; 48];
        max48[0] = 0x80;
        let mut expected48 = Vec::with_capacity(49);
        expected48.push(0);
        expected48.extend_from_slice(&max48);
        test(&max48, &expected48);
    }

    #[test]
    fn to_der_p384_max_length() {
        let sig = Signature {
            r: [0xff; 48],
            s: [0x80; 48],
        };
        let der = sig.to_der();
        assert_eq!(der.len(), 104);
        assert_eq!(der[0], 0x30);
        assert_eq!(der[1], 102);
        assert_eq!(&der[2..5], &[0x02, 49, 0x00]);
        assert_eq!(&der[5..53], &[0xff; 48]);
        assert_eq!(&der[53..56], &[0x02, 49, 0x00]);
        assert_eq!(&der[56..104], &[0x80; 48]);
    }
}
