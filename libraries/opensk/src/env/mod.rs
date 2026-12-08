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
use crate::api::connection::HidConnection;
use crate::api::crypto::Crypto;
#[cfg(feature = "es384")]
use crate::api::crypto::EC_P384_FIELD_SIZE;
use crate::api::crypto::ec_signing::Ecdsa;
#[cfg(feature = "ed25519")]
use crate::api::crypto::ec_signing::Ed25519;
use crate::api::crypto::ecdh::Ecdh;
use crate::api::customization::Customization;
#[cfg(feature = "fingerprint")]
use crate::api::fingerprint::Fingerprint;
use crate::api::key_store::KeyStore;
use crate::api::persist::Persist;
use crate::api::rng::Rng;
use crate::api::user_presence::UserPresence;
use crate::ctap::Channel;
use alloc::vec::Vec;

#[cfg(feature = "std")]
pub mod test;

pub type AesKey<E> = <<E as Env>::Crypto as Crypto>::Aes256;
pub type EcdhSk<E> = <<<E as Env>::Crypto as Crypto>::Ecdh as Ecdh>::SecretKey;
pub type EcdhPk<E> = <<<E as Env>::Crypto as Crypto>::Ecdh as Ecdh>::PublicKey;
pub type EcdsaSk<E> = <<<E as Env>::Crypto as Crypto>::Ecdsa as Ecdsa>::SecretKey;
pub type EcdsaPk<E> = <<<E as Env>::Crypto as Crypto>::Ecdsa as Ecdsa>::PublicKey;
pub type EcdsaSignature<E> = <<<E as Env>::Crypto as Crypto>::Ecdsa as Ecdsa>::Signature;
#[cfg(feature = "es384")]
pub type Ecdsa384Sk<E> =
    <<<E as Env>::Crypto as Crypto>::Ecdsa384 as Ecdsa<EC_P384_FIELD_SIZE>>::SecretKey;
#[cfg(feature = "es384")]
pub type Ecdsa384Pk<E> =
    <<<E as Env>::Crypto as Crypto>::Ecdsa384 as Ecdsa<EC_P384_FIELD_SIZE>>::PublicKey;
#[cfg(feature = "es384")]
pub type Ecdsa384Signature<E> =
    <<<E as Env>::Crypto as Crypto>::Ecdsa384 as Ecdsa<EC_P384_FIELD_SIZE>>::Signature;
#[cfg(feature = "ed25519")]
pub type Ed25519Sk<E> = <<<E as Env>::Crypto as Crypto>::Ed25519 as Ed25519>::SecretKey;
#[cfg(feature = "ed25519")]
pub type Ed25519Pk<E> = <<<E as Env>::Crypto as Crypto>::Ed25519 as Ed25519>::PublicKey;
#[cfg(feature = "ed25519")]
pub type Ed25519Signature<E> = <<<E as Env>::Crypto as Crypto>::Ed25519 as Ed25519>::Signature;
pub type Sha<E> = <<E as Env>::Crypto as Crypto>::Sha256;
pub type Hmac<E> = <<E as Env>::Crypto as Crypto>::Hmac256;
pub type Hkdf<E> = <<E as Env>::Crypto as Crypto>::Hkdf256;

/// Describes what CTAP needs to function.
pub trait Env {
    type Rng: Rng;
    type UserPresence: UserPresence;
    type Persist: Persist;
    type KeyStore: KeyStore;
    type Write: core::fmt::Write;
    type Customization: Customization;
    type HidConnection: HidConnection;
    type Clock: Clock;
    type Crypto: Crypto;
    #[cfg(feature = "fingerprint")]
    type Fingerprint: Fingerprint;

    fn rng(&mut self) -> &mut Self::Rng;
    fn user_presence(&mut self) -> &mut Self::UserPresence;
    fn persist(&mut self) -> &mut Self::Persist;
    fn key_store(&mut self) -> &mut Self::KeyStore;
    fn clock(&mut self) -> &mut Self::Clock;
    #[cfg(feature = "fingerprint")]
    fn fingerprint(&mut self) -> &mut Self::Fingerprint;

    /// Creates a write instance for debugging.
    ///
    /// This API doesn't return a reference such that drop may flush.
    /// You may implement write using the defmt or log crate, depending on your
    /// platform.
    fn write(&mut self) -> Self::Write;

    fn customization(&self) -> &Self::Customization;

    /// I/O connection for sending HID packets.
    fn hid_connection(&mut self) -> &mut Self::HidConnection;

    /// Indicates that the last power cycle was not caused by user action.
    fn boots_after_soft_reset(&self) -> bool;

    /// Option to return a firmware version that is shown as device info.
    fn firmware_version(&self) -> Option<u64> {
        None
    }

    /// Option to process a CBOR command before standard parsing.
    ///
    /// Responses are sent on the same channel they were received. Return `None` to continue
    /// regular parsing. Parsing vendor commands may still have side effects, like dropping state
    /// from other commands.
    ///
    /// For standard commands, the format for bytes is one byte of CTAP2 command and a CBOR encoded
    /// map. To be able to reliably detect your payload, consider starting your messages with a
    /// vendor reserved command byte.
    fn process_vendor_command(&mut self, _bytes: &[u8], _channel: Channel) -> Option<Vec<u8>> {
        None
    }
}
