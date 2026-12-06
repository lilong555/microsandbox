//! Convert Python network edits into canonical modification patches.

use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::helpers::{config_dict, extract_opt, parse_network_policy};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn parse_network_modification(
    value: &Bound<'_, PyAny>,
) -> PyResult<microsandbox::sandbox::NetworkModification> {
    let dict = config_dict(value, "NetworkModification")?;
    let parse = |name: &str| -> PyResult<Option<microsandbox::sandbox::NetworkAccessPolicy>> {
        let Some(value) = dict.get_item(name)? else {
            return Ok(None);
        };
        let net = PyDict::new(value.py());
        net.set_item("custom_policy", value)?;
        let policy = parse_network_policy(&net)?
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("missing policy"))?;
        serde_json::from_value(
            serde_json::to_value(policy)
                .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))?,
        )
        .map(Some)
        .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))
    };
    let action = |name: &str| -> PyResult<Option<microsandbox::sandbox::NetworkAccessAction>> {
        extract_opt::<String>(&dict, name)?
            .map(|value| match value.as_str() {
                "allow" => Ok(microsandbox::sandbox::NetworkAccessAction::Allow),
                "deny" => Ok(microsandbox::sandbox::NetworkAccessAction::Deny),
                _ => Err(pyo3::exceptions::PyValueError::new_err(
                    "invalid network default action",
                )),
            })
            .transpose()
    };
    let settings = PyDict::new(value.py());
    for (key, value) in dict.iter() {
        let name: String = key.extract()?;
        if ![
            "replace",
            "rules_replace",
            "rules_add",
            "rules_prepend",
            "rules_remove",
            "default_egress",
            "default_ingress",
        ]
        .contains(&name.as_str())
        {
            settings.set_item(key, value)?;
        }
    }
    let raw: String = value
        .py()
        .import("json")?
        .call_method1("dumps", (settings,))?
        .extract()?;
    let settings = serde_json::from_str(&raw).map_err(|error| {
        pyo3::exceptions::PyValueError::new_err(format!("invalid network settings: {error}"))
    })?;
    Ok(microsandbox::sandbox::NetworkModification {
        replace: parse("replace")?,
        rules_replace: parse("rules_replace")?.map(|policy| policy.rules),
        rules_add: parse("rules_add")?
            .map(|policy| policy.rules)
            .unwrap_or_default(),
        rules_prepend: parse("rules_prepend")?
            .map(|policy| policy.rules)
            .unwrap_or_default(),
        rules_remove: parse("rules_remove")?
            .map(|policy| policy.rules)
            .unwrap_or_default(),
        default_egress: action("default_egress")?,
        default_ingress: action("default_ingress")?,
        ..settings
    })
}
