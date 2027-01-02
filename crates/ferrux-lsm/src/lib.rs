#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, fixed-capacity Linux Security Module (LSM) / MAC policy engine
//! covering SELinux-style (`security/selinux/`) and AppArmor-style (`security/apparmor/`)
//! labeling, Access Vector Cache (AVC), type transitions, enforcing/permissive modes,
//! and bounded audit record emission.
//!
//! Designed for `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap execution with strict
//! workspace lint compliance: no panics, no unchecked indexing, and no unchecked arithmetic.

use ferrux_types::{DeterministicHasher, Errno, LogicalTick, Pid};

/// Maximum length in bytes of a security label component (user, role, type, or profile).
pub const MAX_LABEL_LEN: usize = 32;
/// Default maximum number of MAC allow rules.
pub const DEFAULT_MAX_RULES: usize = 64;
/// Default maximum number of type/profile transition rules.
pub const DEFAULT_MAX_TRANSITIONS: usize = 32;
/// Default capacity of the Access Vector Cache (AVC).
pub const DEFAULT_AVC_CAPACITY: usize = 32;
/// Default capacity of the bounded MAC audit ring buffer.
pub const DEFAULT_AUDIT_CAPACITY: usize = 32;

// Standard object permission bitmask constants.
pub const PERM_READ: u32 = 1 << 0;
pub const PERM_WRITE: u32 = 1 << 1;
pub const PERM_EXECUTE: u32 = 1 << 2;
pub const PERM_APPEND: u32 = 1 << 3;
pub const PERM_CREATE: u32 = 1 << 4;
pub const PERM_UNLINK: u32 = 1 << 5;
pub const PERM_TRANSITION: u32 = 1 << 6;
pub const PERM_BIND: u32 = 1 << 7;
pub const PERM_CONNECT: u32 = 1 << 8;
pub const PERM_SEND: u32 = 1 << 9;
pub const PERM_RECV: u32 = 1 << 10;
pub const PERM_PTRACE: u32 = 1 << 11;
pub const PERM_SIGNAL: u32 = 1 << 12;
pub const PERM_SEARCH: u32 = 1 << 13;
pub const PERM_GETATTR: u32 = 1 << 14;
pub const PERM_SETATTR: u32 = 1 << 15;

/// Fixed-capacity ASCII security label component (no heap allocation).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Label {
    bytes: [u8; MAX_LABEL_LEN],
    len: usize,
}

impl Default for Label {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl Label {
    /// Empty label constant.
    pub const EMPTY: Self = Self {
        bytes: [0u8; MAX_LABEL_LEN],
        len: 0,
    };

    /// Constructs a validated label from ASCII bytes (`1..=MAX_LABEL_LEN`).
    pub fn from_bytes(src: &[u8]) -> Result<Self, Errno> {
        if src.is_empty() || src.len() > MAX_LABEL_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; MAX_LABEL_LEN];
        for (dst, &b) in bytes.iter_mut().zip(src.iter()) {
            if !b.is_ascii_graphic() && b != b'_' && b != b'-' && b != b'/' && b != b'.' {
                return Err(Errno::Einval);
            }
            *dst = b;
        }
        Ok(Self {
            bytes,
            len: src.len(),
        })
    }

    /// Returns the label byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Returns the label length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the label is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn write_hash(&self, h: &mut DeterministicHasher) {
        h.write_u64(u64::try_from(self.len).unwrap_or(0));
        h.write_bytes(self.as_bytes());
    }
}

/// Subject or object MAC security context (SELinux `user:role:type:level` or AppArmor profile).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct SecurityContext {
    pub user: Label,
    pub role: Label,
    pub sec_type: Label,
    pub level: u16,
    pub categories: u64,
}

impl SecurityContext {
    /// Creates a full SELinux-style security context.
    pub fn new(
        user: &[u8],
        role: &[u8],
        sec_type: &[u8],
        level: u16,
        categories: u64,
    ) -> Result<Self, Errno> {
        Ok(Self {
            user: Label::from_bytes(user)?,
            role: Label::from_bytes(role)?,
            sec_type: Label::from_bytes(sec_type)?,
            level,
            categories,
        })
    }

    /// Creates an AppArmor-style profile context using a single profile label.
    pub fn profile(name: &[u8]) -> Result<Self, Errno> {
        let label = Label::from_bytes(name)?;
        Ok(Self {
            user: label,
            role: label,
            sec_type: label,
            level: 0,
            categories: 0,
        })
    }

    /// Computes a deterministic 64-bit FNV-1a hash of this security context.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        self.user.write_hash(&mut h);
        self.role.write_hash(&mut h);
        self.sec_type.write_hash(&mut h);
        h.write_u32(u32::from(self.level));
        h.write_u64(self.categories);
        h.finish()
    }
}

/// Security object class checked by MAC policy rules.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectClass {
    File = 1,
    Dir = 2,
    Process = 3,
    Socket = 4,
    Ipc = 5,
    Key = 6,
    Capability = 7,
}

/// Permission bitmask for an [`ObjectClass`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PermMask(pub u32);

impl PermMask {
    pub const EMPTY: Self = Self(0);

    #[must_use]
    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn missing(self, allowed: Self) -> Self {
        Self(self.0 & !allowed.0)
    }
}

/// Global LSM enforcement mode.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EnforcementMode {
    /// Denials return `Err(Errno::Eacces)` and emit an audit record.
    Enforcing = 1,
    /// Denials are logged and counted as `permissive_allows`, returning `Ok(())`.
    Permissive = 0,
}

/// A MAC allow rule keyed by `(subject_type, object_type, class)`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub subject_type: Label,
    pub object_type: Label,
    pub class: ObjectClass,
    pub allowed: PermMask,
    pub audit_allow: bool,
    pub audit_deny: bool,
}

/// Type/profile transition rule applied during process execution.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TypeTransition {
    pub source_type: Label,
    pub target_type: Label,
    pub class: ObjectClass,
    pub new_type: Label,
}

/// Deterministic Access Vector Cache (AVC) entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct AvcEntry {
    subject_type: Label,
    object_type: Label,
    class: ObjectClass,
    allowed: PermMask,
    audit_allow: bool,
    audit_deny: bool,
    policy_seqno: u64,
}

/// Counters tracking AVC efficiency, evictions, invalidations, and enforcement outcomes.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct AvcStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub invalidations: u64,
    pub denials: u64,
    pub permissive_allows: u64,
}

/// Structured audit event emitted on MAC denials or `audit_allow` hits.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub seqno: u64,
    pub tick: LogicalTick,
    pub pid: Pid,
    pub mode: EnforcementMode,
    pub granted: bool,
    pub subject_type: Label,
    pub object_type: Label,
    pub class: ObjectClass,
    pub requested: PermMask,
    pub denied: PermMask,
}

/// Fixed-capacity MAC policy engine with AVC caching, transitions, and audit ring.
#[derive(Debug)]
pub struct LsmPolicy<
    const MAX_RULES: usize = DEFAULT_MAX_RULES,
    const MAX_TRANS: usize = DEFAULT_MAX_TRANSITIONS,
    const AVC_CAP: usize = DEFAULT_AVC_CAPACITY,
    const AUDIT_CAP: usize = DEFAULT_AUDIT_CAPACITY,
> {
    mode: EnforcementMode,
    policy_seqno: u64,
    rules: [Option<PolicyRule>; MAX_RULES],
    rules_len: usize,
    transitions: [Option<TypeTransition>; MAX_TRANS],
    trans_len: usize,
    avc: [Option<AvcEntry>; AVC_CAP],
    avc_len: usize,
    avc_next_evict: usize,
    avc_stats: AvcStats,
    audit: [Option<AuditRecord>; AUDIT_CAP],
    audit_head: usize,
    audit_len: usize,
    next_audit_seq: u64,
}

impl<const MAX_RULES: usize, const MAX_TRANS: usize, const AVC_CAP: usize, const AUDIT_CAP: usize>
    Default for LsmPolicy<MAX_RULES, MAX_TRANS, AVC_CAP, AUDIT_CAP>
{
    fn default() -> Self {
        Self::new(EnforcementMode::Enforcing)
    }
}

impl<const MAX_RULES: usize, const MAX_TRANS: usize, const AVC_CAP: usize, const AUDIT_CAP: usize>
    LsmPolicy<MAX_RULES, MAX_TRANS, AVC_CAP, AUDIT_CAP>
{
    /// Creates an empty MAC policy defaulting to fail-closed deny-all.
    #[must_use]
    pub const fn new(mode: EnforcementMode) -> Self {
        Self {
            mode,
            policy_seqno: 1,
            rules: [const { None }; MAX_RULES],
            rules_len: 0,
            transitions: [const { None }; MAX_TRANS],
            trans_len: 0,
            avc: [const { None }; AVC_CAP],
            avc_len: 0,
            avc_next_evict: 0,
            avc_stats: AvcStats {
                hits: 0,
                misses: 0,
                evictions: 0,
                invalidations: 0,
                denials: 0,
                permissive_allows: 0,
            },
            audit: [const { None }; AUDIT_CAP],
            audit_head: 0,
            audit_len: 0,
            next_audit_seq: 1,
        }
    }

    /// Returns the active enforcement mode.
    #[must_use]
    pub const fn mode(&self) -> EnforcementMode {
        self.mode
    }

    /// Switches between [`EnforcementMode::Enforcing`] and [`EnforcementMode::Permissive`].
    pub fn set_mode(&mut self, mode: EnforcementMode) {
        self.mode = mode;
    }

    /// Returns the current monotonic policy sequence number.
    #[must_use]
    pub const fn policy_seqno(&self) -> u64 {
        self.policy_seqno
    }

    /// Returns AVC hit/miss/eviction/invalidation and denial counters.
    #[must_use]
    pub const fn avc_stats(&self) -> AvcStats {
        self.avc_stats
    }

    /// Returns the number of cached AVC entries.
    #[must_use]
    pub const fn avc_len(&self) -> usize {
        self.avc_len
    }

    /// Returns the number of buffered audit records.
    #[must_use]
    pub const fn audit_len(&self) -> usize {
        self.audit_len
    }

    /// Loads or merges a MAC allow rule, incrementing `policy_seqno` and invalidating the AVC.
    pub fn load_rule(&mut self, rule: PolicyRule) -> Result<(), Errno> {
        if rule.subject_type.is_empty() || rule.object_type.is_empty() {
            return Err(Errno::Einval);
        }
        for existing in self.rules.iter_mut().flatten() {
            if existing.subject_type == rule.subject_type
                && existing.object_type == rule.object_type
                && existing.class == rule.class
            {
                existing.allowed = existing.allowed.union(rule.allowed);
                existing.audit_allow = existing.audit_allow || rule.audit_allow;
                existing.audit_deny = existing.audit_deny && rule.audit_deny;
                self.invalidate_avc();
                return Ok(());
            }
        }
        let slot = self.rules.get_mut(self.rules_len).ok_or(Errno::Enospc)?;
        *slot = Some(rule);
        self.rules_len = self.rules_len.saturating_add(1);
        self.invalidate_avc();
        Ok(())
    }

    /// Adds a type/profile transition rule applied during execution.
    pub fn add_type_transition(&mut self, transition: TypeTransition) -> Result<(), Errno> {
        if transition.source_type.is_empty()
            || transition.target_type.is_empty()
            || transition.new_type.is_empty()
        {
            return Err(Errno::Einval);
        }
        let slot = self
            .transitions
            .get_mut(self.trans_len)
            .ok_or(Errno::Enospc)?;
        *slot = Some(transition);
        self.trans_len = self.trans_len.saturating_add(1);
        Ok(())
    }

    /// Explicitly reloads policy generation and flushes the entire AVC.
    pub fn reload_policy(&mut self) {
        self.invalidate_avc();
    }

    fn invalidate_avc(&mut self) {
        self.policy_seqno = self.policy_seqno.saturating_add(1);
        for slot in &mut self.avc {
            if slot.take().is_some() {
                self.avc_stats.invalidations = self.avc_stats.invalidations.saturating_add(1);
            }
        }
        self.avc_len = 0;
        self.avc_next_evict = 0;
    }

    fn lookup_rules(
        &self,
        subject_type: Label,
        object_type: Label,
        class: ObjectClass,
    ) -> (PermMask, bool, bool) {
        let mut allowed = PermMask::EMPTY;
        let mut audit_allow = false;
        let mut audit_deny = true;
        for rule in self.rules.iter().flatten() {
            if rule.subject_type == subject_type
                && rule.object_type == object_type
                && rule.class == class
            {
                allowed = allowed.union(rule.allowed);
                audit_allow = audit_allow || rule.audit_allow;
                audit_deny = audit_deny && rule.audit_deny;
            }
        }
        (allowed, audit_allow, audit_deny)
    }

    fn avc_insert(&mut self, entry: AvcEntry) {
        if AVC_CAP == 0 {
            return;
        }
        if self.avc_len < AVC_CAP
            && let Some(slot) = self.avc.get_mut(self.avc_len)
        {
            *slot = Some(entry);
            self.avc_len = self.avc_len.saturating_add(1);
            return;
        }
        let idx = self.avc_next_evict;
        if let Some(slot) = self.avc.get_mut(idx) {
            *slot = Some(entry);
            self.avc_stats.evictions = self.avc_stats.evictions.saturating_add(1);
        }
        self.avc_next_evict = idx
            .checked_add(1)
            .and_then(|n| n.checked_rem(AVC_CAP))
            .unwrap_or(0);
    }

    fn push_audit(&mut self, record: AuditRecord) {
        if AUDIT_CAP == 0 {
            return;
        }
        let tail = self
            .audit_head
            .checked_add(self.audit_len)
            .and_then(|n| n.checked_rem(AUDIT_CAP))
            .unwrap_or(0);
        if let Some(slot) = self.audit.get_mut(tail) {
            *slot = Some(record);
            if self.audit_len < AUDIT_CAP {
                self.audit_len = self.audit_len.saturating_add(1);
            } else {
                self.audit_head = self
                    .audit_head
                    .checked_add(1)
                    .and_then(|n| n.checked_rem(AUDIT_CAP))
                    .unwrap_or(0);
            }
        }
    }

    /// Pops the oldest buffered audit record.
    pub fn pop_audit(&mut self) -> Option<AuditRecord> {
        if self.audit_len == 0 || AUDIT_CAP == 0 {
            return None;
        }
        let record = self.audit.get_mut(self.audit_head)?.take()?;
        self.audit_head = self
            .audit_head
            .checked_add(1)
            .and_then(|n| n.checked_rem(AUDIT_CAP))
            .unwrap_or(0);
        self.audit_len = self.audit_len.saturating_sub(1);
        Some(record)
    }

    /// Evaluates MAC access control for `(subject, object, class, requested)`.
    ///
    /// Fail-closed: if no matching allow rule exists, all requested permissions are denied.
    /// In [`EnforcementMode::Enforcing`], denials return `Err(Errno::Eacces)`.
    /// In [`EnforcementMode::Permissive`], denials are audited, counted under
    /// `permissive_allows`, and return `Ok(())`.
    pub fn check_access(
        &mut self,
        pid: Pid,
        subject: &SecurityContext,
        object: &SecurityContext,
        class: ObjectClass,
        requested: PermMask,
        tick: LogicalTick,
    ) -> Result<(), Errno> {
        let mut cached = None;
        for entry in self.avc.iter().flatten() {
            if entry.policy_seqno == self.policy_seqno
                && entry.subject_type == subject.sec_type
                && entry.object_type == object.sec_type
                && entry.class == class
            {
                cached = Some(*entry);
                break;
            }
        }

        let entry = match cached {
            Some(hit) => {
                self.avc_stats.hits = self.avc_stats.hits.saturating_add(1);
                hit
            }
            None => {
                self.avc_stats.misses = self.avc_stats.misses.saturating_add(1);
                let (allowed, audit_allow, audit_deny) =
                    self.lookup_rules(subject.sec_type, object.sec_type, class);
                let new_entry = AvcEntry {
                    subject_type: subject.sec_type,
                    object_type: object.sec_type,
                    class,
                    allowed,
                    audit_allow,
                    audit_deny,
                    policy_seqno: self.policy_seqno,
                };
                self.avc_insert(new_entry);
                new_entry
            }
        };

        let denied = requested.missing(entry.allowed);
        let granted = denied.is_empty();
        if (granted && entry.audit_allow) || (!granted && entry.audit_deny) {
            let seqno = self.next_audit_seq;
            self.next_audit_seq = self.next_audit_seq.saturating_add(1);
            self.push_audit(AuditRecord {
                seqno,
                tick,
                pid,
                mode: self.mode,
                granted,
                subject_type: subject.sec_type,
                object_type: object.sec_type,
                class,
                requested,
                denied,
            });
        }

        if granted {
            return Ok(());
        }
        self.avc_stats.denials = self.avc_stats.denials.saturating_add(1);
        match self.mode {
            EnforcementMode::Enforcing => Err(Errno::Eacces),
            EnforcementMode::Permissive => {
                self.avc_stats.permissive_allows =
                    self.avc_stats.permissive_allows.saturating_add(1);
                Ok(())
            }
        }
    }

    /// Computes the resulting security context after an execution type/profile transition.
    #[must_use]
    pub fn compute_exec_transition(
        &self,
        subject: &SecurityContext,
        target: &SecurityContext,
        class: ObjectClass,
    ) -> SecurityContext {
        for trans in self.transitions.iter().flatten() {
            if trans.source_type == subject.sec_type
                && trans.target_type == target.sec_type
                && trans.class == class
            {
                let mut next = *subject;
                next.sec_type = trans.new_type;
                return next;
            }
        }
        *subject
    }

    /// Verifies structural invariants across rules, transitions, AVC, and audit ring.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.rules_len > MAX_RULES
            || self.trans_len > MAX_TRANS
            || self.avc_len > AVC_CAP
            || self.audit_len > AUDIT_CAP
        {
            return Err(Errno::Eoverflow);
        }
        if self.policy_seqno == 0 || self.next_audit_seq == 0 {
            return Err(Errno::Einval);
        }
        if AVC_CAP > 0 && self.avc_next_evict >= AVC_CAP {
            return Err(Errno::Einval);
        }
        if AUDIT_CAP > 0 && self.audit_head >= AUDIT_CAP {
            return Err(Errno::Einval);
        }
        for entry in self.avc.iter().flatten() {
            if entry.policy_seqno != self.policy_seqno {
                return Err(Errno::Einval);
            }
        }
        let actual_rules = self.rules.iter().flatten().count();
        let actual_trans = self.transitions.iter().flatten().count();
        let actual_avc = self.avc.iter().flatten().count();
        let actual_audit = self.audit.iter().flatten().count();
        if actual_rules != self.rules_len
            || actual_trans != self.trans_len
            || actual_avc != self.avc_len
            || actual_audit != self.audit_len
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the full LSM policy and cache state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(u32::from(self.mode as u8));
        h.write_u64(self.policy_seqno);
        h.write_u64(u64::try_from(self.rules_len).unwrap_or(0));
        for rule in self.rules.iter().flatten() {
            rule.subject_type.write_hash(&mut h);
            rule.object_type.write_hash(&mut h);
            h.write_u32(u32::from(rule.class as u8));
            h.write_u32(rule.allowed.bits());
            h.write_u32(u32::from(rule.audit_allow));
            h.write_u32(u32::from(rule.audit_deny));
        }
        h.write_u64(u64::try_from(self.trans_len).unwrap_or(0));
        for trans in self.transitions.iter().flatten() {
            trans.source_type.write_hash(&mut h);
            trans.target_type.write_hash(&mut h);
            h.write_u32(u32::from(trans.class as u8));
            trans.new_type.write_hash(&mut h);
        }
        h.write_u64(self.avc_stats.hits);
        h.write_u64(self.avc_stats.misses);
        h.write_u64(self.avc_stats.evictions);
        h.write_u64(self.avc_stats.invalidations);
        h.write_u64(self.avc_stats.denials);
        h.write_u64(self.avc_stats.permissive_allows);
        h.write_u64(u64::try_from(self.audit_len).unwrap_or(0));
        h.finish()
    }
}
