"""Review explicit declarations in Kubernetes JSON without cluster access."""
import hashlib
import json
import re

SOURCE = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
CLUSTER_SOURCE = "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
RULES = {
    "K01": ("privileged", False, "Disable privileged mode for this container."),
    "K02": ("allowPrivilegeEscalation", False, "Set allowPrivilegeEscalation to false."),
    "K03": ("runAsNonRoot", True, "Require a non-root user at container or pod level."),
    "K04": ("hostNetwork", False, "Use an isolated pod network unless an exception is documented."),
    "K05": ("hostPID", False, "Use an isolated process namespace."),
    "K06": ("hostIPC", False, "Use an isolated IPC namespace."),
}
VOLUME_TYPES = frozenset(
    {"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret"}
)
PROFILES = ("legacy", "linux-policy")
IMAGE_DIGEST_RULE = "K17"
READONLY_ROOT_RULE = "K18"
DIGEST_PIN = re.compile(r"@sha256:[0-9a-fA-F]{64}\Z")
IMAGE_DIGEST_GUIDANCE = (
    "Pin the image by digest (image@sha256:<64 hex>) so a retest compares the same artifact."
)
READONLY_ROOT_GUIDANCE = (
    "Set securityContext.readOnlyRootFilesystem to true and mount the writable paths explicitly."
)
TEMPLATES = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}
META_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}\Z")
RBAC_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,252}\Z")
SAFE_KEY = re.compile(r"[A-Za-z][A-Za-z0-9]{0,40}\Z")
CAP_TOKEN = re.compile(r"[A-Z0-9_]{1,40}\Z")


def name(value):
    if not isinstance(value, str) or not META_NAME.fullmatch(value):
        raise ValueError("Expected a Kubernetes resource name")
    return value


def rbac_name(value):
    if not isinstance(value, str) or not RBAC_NAME.fullmatch(value):
        raise ValueError("Expected a valid Kubernetes RBAC resource name")
    return value


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def observation(rows, prefix, locator, settings, rule, inherited=None, default=None):
    key, desired, guidance = RULES[rule]
    source = settings
    if key not in source and inherited and key in inherited[0]:
        source, locator = inherited
    present = key in source
    value = source.get(key, default)
    if type(value) not in (bool, type(None)) or present and value is None:
        raise ValueError(f"Expected boolean at {locator}/{key}")
    state = "unresolved"
    if present or default is not None:
        state = "pass" if value == desired else "review"
    rows.append({"id": prefix + "/" + rule, "rule": rule, "state": state,
                 "at": locator + "/" + key, "observed": value, "guidance": guidance})


def policy_result(rows, prefix, rule, pointer, passed, guidance, observed="unset"):
    rows.append({"id": prefix + "/" + rule, "rule": rule, "state": "pass" if passed else "review",
                 "at": pointer, "observed": observed, "guidance": guidance})


def array(value):
    if not isinstance(value, list):
        raise ValueError("Expected a JSON array")
    return value


def sanitized_image(image):
    """The image without registry credentials or the registry host.

    A reference such as ``user:pass@registry.example:5000/team/app:1`` keeps only
    ``team/app:1``: the report must not carry a credential or a full URL.
    """
    reference = image.strip()
    if "@" in reference and not DIGEST_PIN.search(reference):
        reference = reference.rsplit("@", 1)[-1]
    head, separator, tail = reference.partition("/")
    if separator and ("." in head or ":" in head or head == "localhost"):
        reference = tail
    return reference[:120] if reference else "unset"


def image_digest_result(rows, resource, container_path, container):
    """Opt-in K17: an image referenced by a mutable tag instead of a digest."""
    image = container.get("image")
    if not isinstance(image, str) or not image.strip():
        return
    policy_result(rows, resource, IMAGE_DIGEST_RULE, container_path + "/image",
                  bool(DIGEST_PIN.search(image)), IMAGE_DIGEST_GUIDANCE, sanitized_image(image))


def readonly_root_result(rows, resource, container_path, security):
    """Opt-in K18: a container whose root filesystem is not declared read-only."""
    value = security.get("readOnlyRootFilesystem")
    if value is not None and type(value) is not bool:
        raise ValueError(f"Expected boolean at {container_path}/securityContext/readOnlyRootFilesystem")
    policy_result(rows, resource, READONLY_ROOT_RULE, container_path + "/securityContext/readOnlyRootFilesystem",
                  value is True, READONLY_ROOT_GUIDANCE,
                  "true" if value is True else "false" if value is False else "unset")


def _seccomp_observed(value):
    if value is None:
        return "unset"
    if isinstance(value, dict):
        kind = value.get("type")
        if kind in ("RuntimeDefault", "Localhost", "Unconfined"):
            return kind
    return "custom"


def _caps_observed(value):
    if value is None:
        return "unset"
    capabilities = mapping(value)
    drop = [item for item in array(capabilities.get("drop", [])) if isinstance(item, str) and CAP_TOKEN.fullmatch(item)]
    add = [item for item in array(capabilities.get("add", [])) if isinstance(item, str) and CAP_TOKEN.fullmatch(item)]
    return {"drop": drop[:16], "add": add[:16]}


def _procmount_observed(value):
    if value is None:
        return "unset"
    if value in ("Default", "Unmasked"):
        return value
    return "custom"


def _apparmor_observed(profile):
    if profile is None:
        return "unset"
    kind = text(mapping(profile).get("type"))
    return kind if kind in ("RuntimeDefault", "Localhost", "Unconfined") else "custom"


def _selinux_observed(options):
    if options is None:
        return "unset"
    return "allowed" if selinux_allowed(options) else "restricted-options-set"


def additional_container_checks(rows, prefix, locator, security, pod_pointer, pod_security, container, container_path):
    def check(rule, field, predicate, obs_fn, guidance, inherit=False):
        value, origin = security.get(field), locator
        if inherit and field not in security and field in pod_security:
            value, origin = pod_security[field], pod_pointer
        policy_result(rows, prefix, rule, origin + "/" + field, predicate(value), guidance, obs_fn(value))

    def seccomp(value):
        return isinstance(value, dict) and value.get("type") in ("RuntimeDefault", "Localhost")

    def capability_policy(value):
        if value is None:
            return False
        capabilities = mapping(value)
        drop = array(capabilities.get("drop", []))
        add = array(capabilities.get("add", []))
        return "ALL" in drop and all(item == "NET_BIND_SERVICE" for item in add)

    def uid_observed(uid):
        return uid if type(uid) is int else ("unset" if uid is None else "invalid")

    check("K08", "seccompProfile", seccomp, _seccomp_observed,
          "Declare RuntimeDefault or an approved Localhost seccomp profile.", True)
    check("K09", "runAsUser", lambda uid: uid is None or type(uid) is int and uid > 0, uid_observed,
          "Avoid UID 0.", True)
    check("K10", "capabilities", capability_policy, _caps_observed,
          "Drop ALL capabilities. Add only NET_BIND_SERVICE if required.")
    check("K11", "procMount", lambda value: value in (None, "Default"), _procmount_observed,
          "Use the default proc filesystem masks.")

    ports = array(container.get("ports", []))
    bad_port = next(
        ((idx, mapping(port).get("hostPort", 0))
         for idx, port in enumerate(ports)
         if not (type(mapping(port).get("hostPort", 0)) is int and mapping(port).get("hostPort", 0) == 0)),
        None,
    )
    port_pointer = f"{container_path}/ports/{bad_port[0]}/hostPort" if bad_port else container_path + "/ports"
    port_obs = (bad_port[1] if type(bad_port[1]) is int else "invalid") if bad_port else 0
    policy_result(rows, prefix, "K12", port_pointer, bad_port is None, "Avoid binding a host port.", port_obs)

    policy_result(rows, prefix, "K13", locator + "/appArmorProfile",
                  apparmor_type_allowed(security.get("appArmorProfile")), APPARMOR_GUIDANCE,
                  _apparmor_observed(security.get("appArmorProfile")))
    policy_result(rows, prefix, "K14", locator + "/seLinuxOptions",
                  selinux_allowed(security.get("seLinuxOptions")), SELINUX_GUIDANCE,
                  _selinux_observed(security.get("seLinuxOptions")))
    hosts = []
    for field in ("livenessProbe", "readinessProbe", "startupProbe"):
        hosts += handler_hosts(container.get(field), f"{container_path}/{field}")
    lifecycle = mapping(container.get("lifecycle") or {})
    for field in ("postStart", "preStop"):
        hosts += handler_hosts(lifecycle.get(field), f"{container_path}/lifecycle/{field}")
    policy_result(rows, prefix, "K15", hosts[0] if hosts else container_path,
                  not hosts, "Remove the host override from probes and lifecycle handlers.",
                  "host-override-set" if hosts else "unset")


SELINUX_TYPES = frozenset({"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"})
SAFE_SYSCTLS = frozenset({
    "kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range", "net.ipv4.ip_unprivileged_port_start", "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
})
APPARMOR_PREFIX = "container.apparmor.security.beta.kubernetes.io/"
APPARMOR_GUIDANCE = "Use the RuntimeDefault or a Localhost AppArmor profile, never Unconfined."
SELINUX_GUIDANCE = "Use an allowed SELinux type and leave user and role unset."


def _walk(obj, pointer):
    for part in pointer[1:].split("/"):
        obj = mapping(obj.get(part))
    return obj


def escape(token):
    return token.replace("~", "~0").replace("/", "~1")


def text(value):
    if value is not None and not isinstance(value, str):
        raise ValueError("Expected a string value")
    return value or ""


def apparmor_type_allowed(profile):
    if profile is None:
        return True
    return text(mapping(profile).get("type")) in ("RuntimeDefault", "Localhost")


def selinux_allowed(options):
    if options is None:
        return True
    options = mapping(options)
    return (text(options.get("type")) in SELINUX_TYPES
            and not text(options.get("user")) and not text(options.get("role")))


def handler_hosts(handler, at):
    if handler is None:
        return []
    handler = mapping(handler)
    found = []
    for kind in ("httpGet", "tcpSocket"):
        action = handler.get(kind)
        if action is not None and text(mapping(action).get("host")):
            found.append(f"{at}/{kind}/host")
    return found


def pod_level_checks(rows, resource, security_pointer, pod_security, pod_meta, meta_pointer):
    policy_result(rows, resource, "K13", security_pointer + "/appArmorProfile",
                  apparmor_type_allowed(pod_security.get("appArmorProfile")), APPARMOR_GUIDANCE,
                  _apparmor_observed(pod_security.get("appArmorProfile")))
    annotations = mapping(pod_meta.get("annotations") or {})
    for key in sorted(annotations):
        if key.startswith(APPARMOR_PREFIX):
            value = text(annotations[key])
            allowed = not value or value == "runtime/default" or value.startswith("localhost/")
            ann_obs = ("unset" if not value else
                       "runtime/default" if value == "runtime/default" else
                       "localhost/*" if value.startswith("localhost/") else
                       "unconfined" if value == "unconfined" else "custom")
            # The suffix names a container; it becomes part of the observation ID.
            policy_result(rows, f"{resource}/annotation/{name(key[len(APPARMOR_PREFIX):])}", "K13",
                          f"{meta_pointer}/annotations/{escape(key)}", allowed, APPARMOR_GUIDANCE, ann_obs)
    policy_result(rows, resource, "K14", security_pointer + "/seLinuxOptions",
                  selinux_allowed(pod_security.get("seLinuxOptions")), SELINUX_GUIDANCE,
                  _selinux_observed(pod_security.get("seLinuxOptions")))
    sysctls = array(pod_security.get("sysctls") or [])
    unsafe = [index for index, entry in enumerate(sysctls)
              if text(mapping(entry).get("name")) not in SAFE_SYSCTLS]
    sysctl_obs = "unsafe-sysctl" if unsafe else ("safe-sysctls" if sysctls else "unset")
    policy_result(rows, resource, "K16",
                  f"{security_pointer}/sysctls/{unsafe[0]}" if unsafe else security_pointer + "/sysctls",
                  not unsafe, "Use only sysctls in the Pod Security Standards safe set.", sysctl_obs)


def _volume_keys(volume):
    return sorted(k if SAFE_KEY.fullmatch(k) else "custom" for k in (set(mapping(volume)) - {"name"}))


def audit(raw, profile="legacy", *, image_digests=False, source_sha256=None, readonly_root=False):
    """Review one Kubernetes JSON declaration.

    ``source_sha256`` names the digest of the file the operator pointed at when
    ``raw`` is a normalized form of it (a YAML manifest converted to JSON), so the
    report still ties to that file. Without it the digest covers ``raw``.
    """
    if profile not in PROFILES:
        raise ValueError("Unsupported Kubernetes review profile")
    try:
        obj = mapping(json.loads(raw))
    except json.JSONDecodeError:
        raise ValueError("Expected one Kubernetes object as JSON. YAML is not read directly: convert it first, "
                         "for example with `kubectl apply --dry-run=client -o json -f <file>`") from None
    kind = obj.get("kind")
    if not isinstance(kind, str):
        raise ValueError("Expected a Kubernetes kind")
    versions = {"Pod": "v1", "Job": "batch/v1", "CronJob": "batch/v1",
                **dict.fromkeys(TEMPLATES - {"Job"}, "apps/v1")}
    if kind not in versions or obj.get("apiVersion") != versions[kind]:
        raise ValueError("Unsupported Kubernetes kind or apiVersion (use review-cluster for Role, ClusterRole, "
                         "RoleBinding, ClusterRoleBinding, Service, Secret, NetworkPolicy or List). "
                         "Supported: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob, one object per file")
    meta = mapping(obj.get("metadata"))
    resource = "/".join([name(meta.get("namespace", "default")), str(kind), name(meta.get("name"))])
    pointer = "/spec"
    if kind in TEMPLATES:
        pointer += "/template/spec"
    elif kind == "CronJob":
        pointer += "/jobTemplate/spec/template/spec"
    elif kind != "Pod":
        raise ValueError("Supported inputs: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob")
    spec = obj
    for part in pointer[1:].split("/"):
        spec = mapping(spec.get(part))
    os_name = mapping(spec.get("os", {})).get("name", "linux")
    if os_name != "linux":
        raise ValueError("These checks require a Linux pod spec")
    rows = []
    for rule in (("K04", "K05", "K06") if profile == "linux-policy" else ("K04", "K05")):
        observation(rows, resource, pointer, spec, rule, default=False if profile == "linux-policy" else None)
    if profile == "linux-policy":
        volumes = array(spec.get("volumes", []))
        # Upstream admission checks each declared source against the allowlist; point to the first offending index.
        bad_vol = next(
            ((idx, _volume_keys(vol)) for idx, vol in enumerate(volumes)
             if not (set(mapping(vol)) - {"name"} <= VOLUME_TYPES)),
            None,
        )
        vol_pointer = f"{pointer}/volumes/{bad_vol[0]}" if bad_vol else pointer + "/volumes"
        vol_obs = bad_vol[1] if bad_vol else sorted({k for vol in volumes for k in _volume_keys(vol)})
        policy_result(rows, resource, "K07", vol_pointer, bad_vol is None,
                      "Use a supported Restricted policy volume type.", vol_obs)
    pod_security = mapping(spec.get("securityContext", {}))
    if profile == "linux-policy":
        pod_meta = meta if kind == "Pod" else mapping(
            _walk(obj, pointer.rsplit("/spec", 1)[0]).get("metadata", {}))
        meta_pointer = "/metadata" if kind == "Pod" else pointer.rsplit("/spec", 1)[0] + "/metadata"
        pod_level_checks(rows, resource, pointer + "/securityContext", pod_security, pod_meta, meta_pointer)
    if not isinstance(spec.get("containers"), list) or not spec["containers"]:
        raise ValueError("At least one container required")
    names = set()
    for category in ("containers", "initContainers", "ephemeralContainers"):
        containers = spec.get(category, [])
        if not isinstance(containers, list):
            raise ValueError(f"Expected array at {pointer}/{category}")
        for index, item in enumerate(containers):
            container = mapping(item)
            identity = name(container.get("name"))
            if identity in names:
                raise ValueError("Duplicate container name")
            names.add(identity)
            prefix = f"{resource}/{category}/{identity}"
            container_path = f"{pointer}/{category}/{index}"
            locator = container_path + "/securityContext"
            security = mapping(container.get("securityContext", {}))
            for rule in ("K01", "K02", "K03"):
                inherited = (pod_security, pointer + "/securityContext") if rule == "K03" else None
                observation(rows, prefix, locator, security, rule, inherited,
                            default=False if profile == "linux-policy" and rule == "K01" else None)
                if profile == "linux-policy" and rule in ("K02", "K03") and rows[-1]["state"] == "unresolved":
                    rows[-1]["state"] = "review"
            if profile == "linux-policy":
                additional_container_checks(rows, prefix, locator, security, pointer + "/securityContext",
                                            pod_security, container, container_path)
            if image_digests:
                image_digest_result(rows, prefix, container_path, container)
            if readonly_root:
                readonly_root_result(rows, prefix, container_path, security)
    report = {"format": "open_security_agent.review/1", "resource": resource,
              "input_sha256": source_sha256 or hashlib.sha256(raw).hexdigest(),
              "source": SOURCE, "observations": rows}
    if profile != "legacy":
        report["profile"] = profile
    if image_digests:
        report["image_digests"] = True
    if readonly_root:
        report["readonly_root"] = True
    return report


# --- Kubernetes cluster-perimeter manifest checks (RBAC, Service, Secret, NetworkPolicy, List) ---

CLUSTER_VERSIONS = {
    "Role": "rbac.authorization.k8s.io/v1",
    "ClusterRole": "rbac.authorization.k8s.io/v1",
    "RoleBinding": "rbac.authorization.k8s.io/v1",
    "ClusterRoleBinding": "rbac.authorization.k8s.io/v1",
    "Service": "v1",
    "Secret": "v1",
    "NetworkPolicy": "networking.k8s.io/v1",
}
ESCALATION_VERBS = frozenset({"escalate", "bind", "impersonate"})
SENSITIVE_RESOURCES = frozenset({
    "secrets", "pods/exec", "pods/attach", "pods/portforward",
    "pods/ephemeralcontainers", "nodes/proxy", "serviceaccounts/token",
})
BROAD_SUBJECTS = frozenset({
    "system:unauthenticated", "system:anonymous", "system:authenticated", "system:serviceaccounts",
})


def _audit_single_cluster_obj(obj, base_pointer=""):
    kind = obj.get("kind")
    if not isinstance(kind, str) or kind not in CLUSTER_VERSIONS or obj.get("apiVersion") != CLUSTER_VERSIONS[kind]:
        raise ValueError("Unsupported Kubernetes cluster object kind or apiVersion. Supported: Role, ClusterRole, "
                         "RoleBinding, ClusterRoleBinding, Service, Secret, NetworkPolicy and List")
    meta = mapping(obj.get("metadata"))
    ns = "cluster" if kind in ("ClusterRole", "ClusterRoleBinding") else name(meta.get("namespace", "default"))
    res_name = rbac_name(meta.get("name")) if "Role" in kind else name(meta.get("name"))
    resource = f"{ns}/{kind}/{res_name}"
    rows = []

    if kind in ("Role", "ClusterRole"):
        rules = array(obj.get("rules") or [])
        wild_verb_idx = next((i for i, r in enumerate(rules) if "*" in array(mapping(r).get("verbs", []))), None)
        policy_result(
            rows, resource, "C01",
            f"{base_pointer}/rules/{wild_verb_idx}/verbs" if wild_verb_idx is not None else f"{base_pointer}/rules",
            wild_verb_idx is None, "Replace wildcard RBAC verbs ('*') with explicit least-privilege verbs.",
            "wildcard-verb" if wild_verb_idx is not None else "explicit-verbs",
        )
        wild_res_idx = next(
            (i for i, r in enumerate(rules)
             if "*" in array(mapping(r).get("resources", [])) or "*" in array(mapping(r).get("apiGroups", []))),
            None,
        )
        policy_result(
            rows, resource, "C02",
            f"{base_pointer}/rules/{wild_res_idx}/resources" if wild_res_idx is not None else f"{base_pointer}/rules",
            wild_res_idx is None, "Replace wildcard RBAC resources or apiGroups ('*') with explicit targets.",
            "wildcard-resource-or-group" if wild_res_idx is not None else "explicit-targets",
        )
        esc_idx = None
        esc_reason = "none"
        for i, raw_rule in enumerate(rules):
            r = mapping(raw_rule)
            verbs = {str(v).lower() for v in array(r.get("verbs", []))}
            resources = {str(x).lower() for x in array(r.get("resources", []))}
            if verbs & ESCALATION_VERBS:
                esc_idx, esc_reason = i, "escalation-verb"
                break
            if resources & SENSITIVE_RESOURCES:
                esc_idx, esc_reason = i, "sensitive-resource"
                break
        policy_result(
            rows, resource, "C03",
            f"{base_pointer}/rules/{esc_idx}" if esc_idx is not None else f"{base_pointer}/rules",
            esc_idx is None,
            "Restrict access to secrets, pods/exec, nodes/proxy, serviceaccounts/token, and RBAC escalation verbs.",
            esc_reason,
        )

    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        role_ref = mapping(obj.get("roleRef") or {})
        is_cluster_admin = role_ref.get("name") == "cluster-admin"
        subjects = array(obj.get("subjects") or [])
        broad_idx = next(
            (i for i, s in enumerate(subjects)
             if str(mapping(s).get("name", "")) in BROAD_SUBJECTS),
            None,
        )
        passed = (not is_cluster_admin) and (broad_idx is None)
        at = (f"{base_pointer}/roleRef/name" if is_cluster_admin else
              f"{base_pointer}/subjects/{broad_idx}/name" if broad_idx is not None else f"{base_pointer}/subjects")
        obs = "cluster-admin" if is_cluster_admin else ("broad-subject" if broad_idx is not None else "scoped-binding")
        policy_result(
            rows, resource, "C04", at, passed,
            "Avoid binding cluster-admin or broad built-in groups (system:unauthenticated, system:authenticated).",
            obs,
        )

    elif kind == "Service":
        spec = mapping(obj.get("spec") or {})
        svc_type = text(spec.get("type") or "ClusterIP")
        ext_ips = array(spec.get("externalIPs") or [])
        lb_ranges = array(spec.get("loadBalancerSourceRanges") or [])
        exposed = (
            bool(ext_ips)
            or svc_type == "NodePort"
            or (svc_type == "LoadBalancer" and not lb_ranges)
        )
        at = (f"{base_pointer}/spec/externalIPs" if ext_ips else
              f"{base_pointer}/spec/type" if svc_type in ("NodePort", "LoadBalancer") else f"{base_pointer}/spec")
        obs = ("externalIPs" if ext_ips else
               "NodePort" if svc_type == "NodePort" else
               "LoadBalancer-unrestricted" if exposed else "ClusterIP-or-restricted")
        policy_result(
            rows, resource, "C05", at, not exposed,
            "Prefer ClusterIP + Ingress/Gateway; avoid NodePort, externalIPs, and unrestricted LoadBalancers.",
            obs,
        )

    elif kind == "Secret":
        sec_type = text(obj.get("type") or "Opaque")
        data_map = mapping(obj.get("data") or {})
        str_map = mapping(obj.get("stringData") or {})
        key_count = len(data_map) + len(str_map)
        legacy_sa = sec_type == "kubernetes.io/service-account-token"
        has_inline = key_count > 0
        passed = (not legacy_sa) and (not has_inline)
        at = (f"{base_pointer}/type" if legacy_sa else
              f"{base_pointer}/stringData" if str_map else
              f"{base_pointer}/data" if data_map else (base_pointer or "/metadata"))
        obs = ("service-account-token" if legacy_sa else
               f"inline-secret-keys:{key_count}" if has_inline else "empty-placeholder")
        policy_result(
            rows, resource, "C06", at, passed,
            "Do not commit populated Secret manifests or long-lived service-account-token Secrets; use projected tokens and external secret stores.",
            obs,
        )

    elif kind == "NetworkPolicy":
        spec = mapping(obj.get("spec") or {})
        policy_types = array(spec.get("policyTypes") or [])
        ingress = array(spec.get("ingress") or [])
        egress = array(spec.get("egress") or [])
        open_pointer = None
        reason = "scoped-policy"
        if not policy_types:
            open_pointer, reason = f"{base_pointer}/spec/policyTypes", "missing-policyTypes"
        for direction, rules_list in (("ingress", ingress), ("egress", egress)):
            for i, raw_rule in enumerate(rules_list):
                r = mapping(raw_rule)
                peer_key = "from" if direction == "ingress" else "to"
                if not r:
                    open_pointer, reason = f"{base_pointer}/spec/{direction}/{i}", f"allow-all-{direction}"
                    break
                for j, peer in enumerate(array(r.get(peer_key) or [])):
                    ip_block = mapping(peer).get("ipBlock")
                    if isinstance(ip_block, dict) and text(ip_block.get("cidr")) in ("0.0.0.0/0", "::/0"):
                        if not array(ip_block.get("except") or []):
                            open_pointer = f"{base_pointer}/spec/{direction}/{i}/{peer_key}/{j}/ipBlock/cidr"
                            reason = f"world-cidr-{direction}"
                            break
                if open_pointer:
                    break
            if open_pointer:
                break
        policy_result(
            rows, resource, "C07", open_pointer or f"{base_pointer}/spec",
            open_pointer is None,
            "Declare explicit policyTypes and avoid allow-all rules or unrestricted 0.0.0.0/0 / ::/0 CIDRs.",
            reason,
        )

    return resource, rows


def audit_cluster(raw):
    """Review Kubernetes RBAC, Service, Secret, NetworkPolicy, or List JSON manifests."""
    try:
        obj = mapping(json.loads(raw))
    except json.JSONDecodeError:
        raise ValueError("Expected one Kubernetes object as JSON. YAML is not read directly: convert it first, "
                         "for example with `kubectl apply --dry-run=client -o json -f <file>`") from None
    kind = obj.get("kind")
    if kind == "List" and obj.get("apiVersion") == "v1":
        items = array(obj.get("items") or [])
        if not items or len(items) > 200:
            raise ValueError("Kubernetes List must contain between 1 and 200 items")
        all_rows = []
        seen_ids = set()
        for idx, item in enumerate(items):
            _res, item_rows = _audit_single_cluster_obj(mapping(item), f"/items/{idx}")
            for row in item_rows:
                if row["id"] in seen_ids:
                    raise ValueError(f"Duplicate resource in List: {row['id']}")
                seen_ids.add(row["id"])
                all_rows.append(row)
        meta = mapping(obj.get("metadata") or {})
        list_name = name(meta["name"]) if "name" in meta else "bundle"
        resource = f"cluster/List/{list_name}"
        return {
            "format": "open_security_agent.review/1",
            "profile": "cluster-policy",
            "resource": resource,
            "input_sha256": hashlib.sha256(raw).hexdigest(),
            "source": CLUSTER_SOURCE,
            "observations": all_rows,
        }

    resource, rows = _audit_single_cluster_obj(obj)
    return {
        "format": "open_security_agent.review/1",
        "profile": "cluster-policy",
        "resource": resource,
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "source": CLUSTER_SOURCE,
        "observations": rows,
    }


def compare(before, after):
    def states(report):
        if mapping(report).get("format") != "open_security_agent.review/1" or not isinstance(report.get("observations"), list):
            raise ValueError("Expected open_security_agent.review/1")
        result = {}
        for row in report["observations"]:
            key = mapping(row).get("id")
            state = row.get("state")
            if not isinstance(key, str) or key in result or state not in ("pass", "review", "unresolved"):
                raise ValueError("Invalid or duplicate observation")
            result[key] = state
        return result

    old, new = states(before), states(after)
    if before.get("profile", "legacy") != after.get("profile", "legacy"):
        raise ValueError("Compare reports generated using the same review profile")
    if before.get("resource") != after.get("resource"):
        raise ValueError("Compare two revisions of the same named resource and namespace")
    return [{"id": k, "before": old.get(k), "after": new.get(k),
             "outcome": "not-comparable" if k not in old or k not in new else
             "corrected-declaration" if old[k] == "review" and new[k] == "pass" else
             "unchanged" if old[k] == new[k] else "changed"}
            for k in sorted(old.keys() | new.keys())]


def retest_manifests(before, after, *, before_sha256=None, after_sha256=None):
    """Evaluate both manifests with built-in policy checks and compare matching observations.

    The ``*_sha256`` arguments name the digests of the files the operator pointed at,
    for inputs that reached the policy checks as normalized JSON.
    """
    if max(len(before), len(after)) > 8 * 1024 * 1024:
        raise ValueError("Manifest exceeds 8 MiB")
    old, new = (audit(raw, "linux-policy", source_sha256=digest)
                for raw, digest in ((before, before_sha256), (after, after_sha256)))
    return {"format": "open_security_agent.policy_retest/1", "method": "static-manifest",
            "profile": "linux-policy", "source": SOURCE, "resource": old["resource"],
            "before_sha256": old["input_sha256"], "after_sha256": new["input_sha256"],
            "checks_executed": {"before": len(old["observations"]), "after": len(new["observations"])},
            "changes": compare(old, new)}


def retest_cluster_manifests(before, after):
    """Evaluate two revisions of a Kubernetes cluster object (RBAC, Service, Secret, NetworkPolicy, List)."""
    if max(len(before), len(after)) > 8 * 1024 * 1024:
        raise ValueError("Manifest exceeds 8 MiB")
    old, new = (audit_cluster(raw) for raw in (before, after))
    return {"format": "open_security_agent.policy_retest/1", "method": "static-cluster-manifest",
            "profile": "cluster-policy", "source": CLUSTER_SOURCE, "resource": old["resource"],
            "before_sha256": old["input_sha256"], "after_sha256": new["input_sha256"],
            "checks_executed": {"before": len(old["observations"]), "after": len(new["observations"])},
            "changes": compare(old, new)}
