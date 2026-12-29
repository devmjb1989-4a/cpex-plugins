// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ContextForge Contributors
use pyo3::prelude::*;
#[cfg(feature = "stub-gen")]
use pyo3_stub_gen::define_stub_info_gatherer;

pub mod engine;

#[pymodule]
fn grantwall_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let _ = pyo3_log::try_init();
    m.add_class::<engine::GrantwallEngine>()?;
    Ok(())
}

#[cfg(feature = "stub-gen")]
define_stub_info_gatherer!(stub_info);
