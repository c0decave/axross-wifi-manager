//! `--self-test` of the three programs: the built-in example profile is read, planned against the
//! built-in radios and turned into a firewall ruleset. Pure, like the rest of this crate: no radio
//! is read and nothing on the host changes, so packages and CI can run it anywhere.

use crate::fixtures;
use crate::plan::{Level, plan};
use crate::profile::Profile;

pub fn run() -> Result<(), String> {
    let profile = Profile::from_toml(fixtures::PROFILE)?;
    let mut secrets = fixtures::secrets();
    // (the fixture's holds a `|`, which the planner refuses for SAE: the demo's replacement)
    secrets.0.insert("lab-sae".into(), "lab sae password".into());
    let host = fixtures::host();
    let plan = plan(&profile, Some(&secrets), &fixtures::caps3(), &host, &[]);
    if let Some(d) = plan.diags.iter().find(|d| d.level == Level::Error) {
        return Err(format!("the example does not plan: {}: {}", d.subject, d.message));
    }
    let rules = crate::firewall::ruleset(&profile, &plan, &host);
    if !rules.to_string().contains("axross_wifi") {
        return Err("the example gives no firewall rules".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_self_test_passes() {
        super::run().unwrap();
    }
}
