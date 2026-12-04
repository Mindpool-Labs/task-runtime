//! The core conformance cases, in identifier order.

mod approvals;
mod dispatch;
mod edges;
mod evidence;
mod operations;
mod profiles;
mod tasks;

use super::{Case, CaseFuture, Ctx};
use std::sync::Arc;

macro_rules! case {
    ($id:literal, $body:path) => {
        Case {
            id: $id,
            run: |ctx: Arc<Ctx>| -> CaseFuture { Box::pin($body(ctx)) },
        }
    };
}

/// Every case, in identifier order.
pub(crate) fn all() -> Vec<Case> {
    vec![
        case!("CONF-001", tasks::conf_001),
        case!("CONF-002", tasks::conf_002),
        case!("CONF-003", tasks::conf_003),
        case!("CONF-004", approvals::conf_004),
        case!("CONF-005", approvals::conf_005),
        case!("CONF-006", approvals::conf_006),
        case!("CONF-007", dispatch::conf_007),
        case!("CONF-008", dispatch::conf_008),
        case!("CONF-009", dispatch::conf_009),
        case!("CONF-010", dispatch::conf_010),
        case!("CONF-011", dispatch::conf_011),
        case!("CONF-012", edges::conf_012),
        case!("CONF-013", edges::conf_013),
        case!("CONF-014", edges::conf_014),
        case!("CONF-015", operations::conf_015),
        case!("CONF-016", operations::conf_016),
        case!("CONF-017", operations::conf_017),
        case!("CONF-018", evidence::conf_018),
        case!("CONF-019", tasks::conf_019),
        case!("CONF-020", operations::conf_020),
        case!("CONF-021", dispatch::conf_021),
        case!("CONF-022", dispatch::conf_022),
        case!("CONF-023", profiles::conf_023),
        case!("CONF-024", profiles::conf_024),
        case!("CONF-025", profiles::conf_025),
        case!("CONF-026", evidence::conf_026),
        case!("CONF-027", profiles::conf_027),
        case!("CONF-028", profiles::conf_028),
        case!("CONF-029", profiles::conf_029),
        case!("CONF-030", approvals::conf_030),
        case!("CONF-031", dispatch::conf_031),
    ]
}
