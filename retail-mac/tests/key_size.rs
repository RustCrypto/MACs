//! Retail MAC takes two independent cipher keys `K || K'`, so its key is
//! twice the key size of the underlying cipher (not twice its block size).
#![allow(missing_docs)]

use aes::{Aes128, Aes192, Aes256};
use cipher::KeySizeUser;
use des::{Des, TdesEde3};
use retail_mac::{KeyInit, Mac, RetailMac};

#[test]
fn key_size_is_twice_cipher_key_size() {
    assert_eq!(<RetailMac<Des> as KeySizeUser>::key_size(), 16);
    assert_eq!(<RetailMac<TdesEde3> as KeySizeUser>::key_size(), 48);
    assert_eq!(<RetailMac<Aes128> as KeySizeUser>::key_size(), 32);
    assert_eq!(<RetailMac<Aes192> as KeySizeUser>::key_size(), 48);
    assert_eq!(<RetailMac<Aes256> as KeySizeUser>::key_size(), 64);
}

macro_rules! check_new {
    ($name:ident, $cipher:ty) => {
        #[test]
        fn $name() {
            let key = retail_mac::Key::<RetailMac<$cipher>>::default();
            let mut mac = <RetailMac<$cipher> as KeyInit>::new(&key);
            mac.update(b"Now is the time for all ");
            let tag = mac.finalize().into_bytes();

            let mut mac = <RetailMac<$cipher> as KeyInit>::new_from_slice(&key).unwrap();
            mac.update(b"Now is the time for all ");
            mac.verify_slice(&tag).unwrap();
        }
    };
}

#[test]
fn new_from_slice_rejects_wrong_lengths() {
    for len in [0, 15, 17, 31, 33, 63, 65] {
        assert!(<RetailMac<Aes128> as KeyInit>::new_from_slice(&vec![0u8; len]).is_err());
    }
    assert!(<RetailMac<Aes128> as KeyInit>::new_from_slice(&[0u8; 32]).is_ok());
}

check_new!(new_tdes_ede3, TdesEde3);
check_new!(new_aes192, Aes192);
check_new!(new_aes256, Aes256);

/// Cross-check `RetailMac<Aes256>` against a direct computation of
/// ISO/IEC 9797-1 MAC algorithm 3: `E_K(D_K'(CBC-MAC_K(msg)))`.
#[test]
fn aes256_matches_manual_computation() {
    use cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt};

    let mut key = [0u8; 64];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap();
    }
    let (k, k_prime) = key.split_at(32);
    let msg = [0x42u8; 32];

    let c = Aes256::new_from_slice(k).unwrap();
    let c_prime = Aes256::new_from_slice(k_prime).unwrap();
    let mut state = Array::default();
    for block in msg.chunks_exact(16) {
        for (s, m) in state.iter_mut().zip(block) {
            *s ^= m;
        }
        c.encrypt_block(&mut state);
    }
    c_prime.decrypt_block(&mut state);
    c.encrypt_block(&mut state);

    let mut mac = <RetailMac<Aes256> as KeyInit>::new_from_slice(&key).unwrap();
    mac.update(&msg);
    mac.verify_slice(&state).unwrap();
}
