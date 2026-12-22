#![no_std]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/26acc39f/logo.svg"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub use digest::{self, KeyInit, Mac};

mod block_api;

use cipher::{AlgorithmName, BlockCipherEncrypt};
use core::fmt;
use digest::{block_api::CoreProxy, block_buffer::BlockSizes};

digest::buffer_fixed!(
    /// Generic CBC-MAC instance.
    #[derive(Clone)]
    pub struct CbcMac<C: (BlockCipherEncrypt<BlockSize: BlockSizes>)>(block_api::CbcMacCore<C>);
    impl: ResetMacTraits InnerInit;
);

impl<C> AlgorithmName for CbcMac<C>
where
    C: BlockCipherEncrypt<BlockSize: BlockSizes> + AlgorithmName,
{
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        <Self as CoreProxy>::Core::write_alg_name(f)
    }
}
