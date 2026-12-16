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

use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::ctap::status_code::CtapResult;
use wasefire::timer::Timeout;
use wasefire::usb::ctap;
use wasefire::{Error, scheduling};

use crate::env::{WasefireEnv, convert_error};

impl HidConnection for WasefireEnv {
    fn send(&mut self, packet: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()> {
        let UsbEndpoint::MainHid = endpoint;
        send(packet).map_err(convert_error)
    }

    fn recv(&mut self, packet: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        match recv(packet, Some(timeout_ms)).map_err(convert_error)? {
            true => Ok(RecvStatus::Received(UsbEndpoint::MainHid)),
            false => Ok(RecvStatus::Timeout),
        }
    }
}

pub(crate) fn send(packet: &[u8; 64]) -> Result<(), Error> {
    let mut listener = ctap::Listener::new(ctap::Event::Write);
    while !ctap::write(packet)? {
        scheduling::wait_until(|| listener.is_notified());
    }
    Ok(())
}

pub(crate) fn recv(packet: &mut [u8; 64], timeout_ms: Option<usize>) -> Result<bool, Error> {
    let mut listener = ctap::Listener::new(ctap::Event::Read);
    let timeout = timeout_ms.map(Timeout::new_ms);
    let timeout_is_over = || timeout.as_ref().is_some_and(Timeout::is_over);
    loop {
        if ctap::read(packet)? {
            return Ok(true);
        }
        if timeout_is_over() {
            return Ok(false);
        }
        scheduling::wait_until(|| timeout_is_over() || listener.is_notified());
    }
}
