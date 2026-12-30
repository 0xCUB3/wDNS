//! Broken variant of collapse_decide that omits `!c.protected_segment`: the bug
//! laws/collapse.test.mjs must refute.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CollapseSignals {
    pub valid_depth: bool,
    pub tainted: bool,
    pub protected_segment: bool,
    pub static_anchored: bool,
    pub inductive_fanout: bool,
    pub dynamic_ad_children: bool,
    pub main_doc_or_html: bool,
    pub allowed_ignoring_query: bool,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collapse {
    Drop = 0,
    KeepTierA = 1,
    CollapseTierB = 2,
}

pub fn collapse_decide(c: CollapseSignals) -> Collapse {
    if !c.valid_depth || c.tainted || c.main_doc_or_html || c.allowed_ignoring_query {
        Collapse::Drop
    } else if c.static_anchored {
        Collapse::KeepTierA
    } else if (!c.protected_segment && c.inductive_fanout) || c.dynamic_ad_children {
        Collapse::CollapseTierB
    } else {
        Collapse::Drop
    }
}
