// SMCstylus M2 Scaner – AI text detection.
//
// @author    Mihai-Călin SIMION <smcstylus@gmail.com> | https://www.smcstylus.com
// @copyright Copyright (c) 2026 Mihai-Călin SIMION
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Detection of chatbot leftovers in the shop's texts.
pub mod clean;
pub mod page;
pub(crate) mod page_ui;
pub mod patterns;
pub mod sources;
