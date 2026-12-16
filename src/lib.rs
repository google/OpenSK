// Copyright 2023 Google LLC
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

//! Wasefire applet running OpenSK.

#![no_std]
wasefire::applet!();

use opensk::Transport;
use opensk::api::connection::{RecvStatus, UsbEndpoint};

mod blink;
mod env;
mod touch;

#[allow(dead_code)]
fn main() -> ! {
    let mut opensk_ctap = opensk::Ctap::new(env::init());
    let mut wink: Option<blink::Blink> = None;
    #[cfg(feature = "ctap1")]
    let mut u2f: Option<touch::Touch> = None;
    debug!("OpenSK initialized");
    loop {
        update_state(&mut wink, opensk_ctap.should_wink(), || {
            blink::Blink::new_ms(100)
        });
        let mut recv_packet = [0; 64];
        let mut timeout = false;
        timeout |= wink.is_some();
        #[cfg(feature = "ctap1")]
        (timeout |= u2f.is_some());
        let received = match env::hid_connection::recv(&mut recv_packet, timeout.then_some(500)) {
            Ok(RecvStatus::Timeout) => false,
            Ok(RecvStatus::Received(endpoint)) => {
                assert_eq!(endpoint, UsbEndpoint::MainHid);
                true
            }
            Err(error) => {
                debug!("Failed to receive HID packet: {error}");
                false
            }
        };
        #[cfg(feature = "ctap1")]
        if u2f.as_ref().is_some_and(|x| x.is_present()) {
            u2f = None;
            opensk_ctap.u2f_grant_user_presence();
        }
        if received {
            for send_packet in opensk_ctap.process_hid_packet(&recv_packet, Transport::MainHid) {
                if let Err(error) = env::hid_connection::send(&send_packet) {
                    debug!("Failed to send HID packet: {error}");
                    break;
                }
            }
        }
        #[cfg(feature = "ctap1")]
        update_state(
            &mut u2f,
            opensk_ctap.u2f_needs_user_presence(),
            touch::Touch::new,
        );
    }
}

fn update_state<T>(state: &mut Option<T>, target: bool, build: impl FnOnce() -> T) {
    *state = match (state.is_some(), target) {
        (true, true) | (false, false) => return,
        (true, false) => None,
        (false, true) => Some(build()),
    }
}
