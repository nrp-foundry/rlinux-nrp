use ferrux_lsm::{
    EnforcementMode, Label, LsmPolicy, ObjectClass, PERM_EXECUTE, PERM_READ, PERM_WRITE, PermMask,
    PolicyRule, SecurityContext, TypeTransition,
};
use ferrux_types::{Errno, LogicalTick, Pid};

fn ctx(user: &[u8], role: &[u8], sec_type: &[u8]) -> SecurityContext {
    SecurityContext::new(user, role, sec_type, 0, 0).unwrap_or_default()
}

fn lbl(raw: &[u8]) -> Label {
    Label::from_bytes(raw).unwrap_or_default()
}

#[test]
fn default_deny_and_enforcing_vs_permissive_modes() {
    let mut lsm: LsmPolicy<8, 4, 4, 8> = LsmPolicy::new(EnforcementMode::Enforcing);
    let subj = ctx(b"system_u", b"system_r", b"httpd_t");
    let obj = ctx(b"system_u", b"object_r", b"shadow_t");

    // Fail-closed default deny.
    assert_eq!(
        lsm.check_access(
            Pid(42),
            &subj,
            &obj,
            ObjectClass::File,
            PermMask::new(PERM_READ),
            LogicalTick(10),
        ),
        Err(Errno::Eacces)
    );
    assert_eq!(lsm.avc_stats().denials, 1);
    assert_eq!(lsm.avc_stats().misses, 1);
    assert_eq!(lsm.audit_len(), 1);

    let rec = lsm.pop_audit();
    assert!(rec.is_some());
    if let Some(r) = rec {
        assert!(!r.granted);
        assert_eq!(r.mode, EnforcementMode::Enforcing);
        assert_eq!(r.pid, Pid(42));
        assert_eq!(r.denied, PermMask::new(PERM_READ));
        assert_eq!(r.seqno, 1);
    }

    // Switching to permissive allows the syscall while auditing and counting permissive_allows.
    lsm.set_mode(EnforcementMode::Permissive);
    assert_eq!(
        lsm.check_access(
            Pid(42),
            &subj,
            &obj,
            ObjectClass::File,
            PermMask::new(PERM_READ),
            LogicalTick(11),
        ),
        Ok(())
    );
    assert_eq!(lsm.avc_stats().hits, 1);
    assert_eq!(lsm.avc_stats().denials, 2);
    assert_eq!(lsm.avc_stats().permissive_allows, 1);
    assert_eq!(lsm.verify_invariants(), Ok(()));
}

#[test]
fn avc_eviction_and_policy_reload_invalidation() {
    let mut lsm: LsmPolicy<8, 4, 2, 8> = LsmPolicy::new(EnforcementMode::Enforcing);
    let subj = ctx(b"u", b"r", b"app_t");
    let obj_a = ctx(b"u", b"r", b"a_t");
    let obj_b = ctx(b"u", b"r", b"b_t");
    let obj_c = ctx(b"u", b"r", b"c_t");

    for target in [b"a_t", b"b_t", b"c_t"] {
        assert_eq!(
            lsm.load_rule(PolicyRule {
                subject_type: lbl(b"app_t"),
                object_type: lbl(target),
                class: ObjectClass::File,
                allowed: PermMask::new(PERM_READ),
                audit_allow: false,
                audit_deny: true,
            }),
            Ok(())
        );
    }

    let read = PermMask::new(PERM_READ);
    assert_eq!(
        lsm.check_access(
            Pid(1),
            &subj,
            &obj_a,
            ObjectClass::File,
            read,
            LogicalTick(1)
        ),
        Ok(())
    );
    assert_eq!(
        lsm.check_access(
            Pid(1),
            &subj,
            &obj_b,
            ObjectClass::File,
            read,
            LogicalTick(2)
        ),
        Ok(())
    );
    assert_eq!(lsm.avc_len(), 2);
    assert_eq!(lsm.avc_stats().evictions, 0);

    // Third distinct entry evicts oldest slot deterministically.
    assert_eq!(
        lsm.check_access(
            Pid(1),
            &subj,
            &obj_c,
            ObjectClass::File,
            read,
            LogicalTick(3)
        ),
        Ok(())
    );
    assert_eq!(lsm.avc_len(), 2);
    assert_eq!(lsm.avc_stats().evictions, 1);

    // Reloading policy increments seqno and invalidates all cached AVC entries.
    let seq_before = lsm.policy_seqno();
    lsm.reload_policy();
    assert_eq!(lsm.policy_seqno(), seq_before.saturating_add(1));
    assert_eq!(lsm.avc_len(), 0);
    assert_eq!(lsm.avc_stats().invalidations, 2);
    assert_eq!(lsm.verify_invariants(), Ok(()));
}

#[test]
fn partial_permission_denial_and_exec_type_transition() {
    let mut lsm: LsmPolicy<4, 4, 4, 8> = LsmPolicy::new(EnforcementMode::Enforcing);
    assert_eq!(
        lsm.load_rule(PolicyRule {
            subject_type: lbl(b"init_t"),
            object_type: lbl(b"conf_t"),
            class: ObjectClass::File,
            allowed: PermMask::new(PERM_READ),
            audit_allow: true,
            audit_deny: true,
        }),
        Ok(())
    );
    assert_eq!(
        lsm.add_type_transition(TypeTransition {
            source_type: lbl(b"init_t"),
            target_type: lbl(b"sshd_exec_t"),
            class: ObjectClass::Process,
            new_type: lbl(b"sshd_t"),
        }),
        Ok(())
    );

    let init = ctx(b"system_u", b"system_r", b"init_t");
    let conf = ctx(b"system_u", b"object_r", b"conf_t");
    let sshd_bin = ctx(b"system_u", b"object_r", b"sshd_exec_t");

    assert_eq!(
        lsm.check_access(
            Pid(1),
            &init,
            &conf,
            ObjectClass::File,
            PermMask::new(PERM_READ),
            LogicalTick(5)
        ),
        Ok(())
    );
    assert_eq!(
        lsm.check_access(
            Pid(1),
            &init,
            &conf,
            ObjectClass::File,
            PermMask::new(PERM_READ | PERM_WRITE),
            LogicalTick(6),
        ),
        Err(Errno::Eacces)
    );
    let transitioned = lsm.compute_exec_transition(&init, &sshd_bin, ObjectClass::Process);
    assert_eq!(transitioned.sec_type, lbl(b"sshd_t"));
    assert_eq!(
        lsm.compute_exec_transition(&init, &conf, ObjectClass::Process)
            .sec_type,
        lbl(b"init_t")
    );
    let _ = PERM_EXECUTE;
}

#[test]
fn label_validation_capacity_limits_and_deterministic_hash() {
    assert_eq!(Label::from_bytes(b""), Err(Errno::Einval));
    assert_eq!(Label::from_bytes(&[b'a'; 33]), Err(Errno::Einval));
    assert_eq!(Label::from_bytes(b"bad label"), Err(Errno::Einval));

    let p1 = SecurityContext::profile(b"/usr/bin/nginx");
    assert!(p1.is_ok());

    let mut a: LsmPolicy<1, 1, 2, 2> = LsmPolicy::new(EnforcementMode::Enforcing);
    let mut b: LsmPolicy<1, 1, 2, 2> = LsmPolicy::new(EnforcementMode::Enforcing);
    assert_eq!(a.hash_state(), b.hash_state());

    let rule = PolicyRule {
        subject_type: lbl(b"a_t"),
        object_type: lbl(b"b_t"),
        class: ObjectClass::Socket,
        allowed: PermMask::new(PERM_READ),
        audit_allow: false,
        audit_deny: true,
    };
    assert_eq!(a.load_rule(rule), Ok(()));
    assert_ne!(a.hash_state(), b.hash_state());
    assert_eq!(b.load_rule(rule), Ok(()));
    assert_eq!(a.hash_state(), b.hash_state());

    let overflow_rule = PolicyRule {
        subject_type: lbl(b"c_t"),
        object_type: lbl(b"d_t"),
        class: ObjectClass::Socket,
        allowed: PermMask::new(PERM_READ),
        audit_allow: false,
        audit_deny: true,
    };
    assert_eq!(a.load_rule(overflow_rule), Err(Errno::Enospc));
    assert_eq!(a.verify_invariants(), Ok(()));
}
