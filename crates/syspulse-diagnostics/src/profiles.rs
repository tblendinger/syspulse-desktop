use crate::types::{ModuleId, Profile};

pub const QUICK_MODULES: &[ModuleId] = &[ModuleId::Processes, ModuleId::Network, ModuleId::Surface];

pub const FULL_MODULES: &[ModuleId] = &[
    ModuleId::Processes,
    ModuleId::Network,
    ModuleId::Persistence,
    ModuleId::Integrity,
    ModuleId::Surface,
];

pub fn profile_modules(profile: Profile) -> &'static [ModuleId] {
    match profile {
        Profile::Quick => QUICK_MODULES,
        Profile::Full => FULL_MODULES,
    }
}
