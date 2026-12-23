#!/usr/bin/env python3
"""One-off ops (2026-12-24, user approved "一起"): move Chuncheon NLB jp3-front2 backend from tokyo-arm (2C)
to tokyo-arm4 (4C), then terminate tokyo-arm. STEP=info|nlb|terminate|all"""
import os, sys, time, oci
sys.argv = [sys.argv[0]]
os.environ.setdefault("SSH_PUBKEY", "x")
STEP = os.environ.get("STEP", "info")
from grab_cfg import cfg, COMP, TENANCY
cc = oci.core.ComputeClient(cfg); vn = oci.core.VirtualNetworkClient(cfg)
OLD_NAME, OLD_IP, NEW_NAME = "tokyo-arm", "158.179.179.3", "tokyo-arm4"
def inst(name):
    r = [i for i in oci.pagination.list_call_get_all_results(cc.list_instances, COMP).data
         if i.display_name == name and i.lifecycle_state not in ("TERMINATED", "TERMINATING")]
    return r[0] if len(r) == 1 else None
def ips(i):
    v = [vn.get_vnic(a.vnic_id).data for a in cc.list_vnic_attachments(COMP, instance_id=i.id).data]
    return v[0].private_ip, v[0].public_ip
old, new = inst(OLD_NAME), inst(NEW_NAME)
if not new or new.lifecycle_state != "RUNNING": print("new 4C not running -> abort"); sys.exit(1)
npriv, npub = ips(new); print(f"new {new.display_name} {new.shape_config.ocpus}C priv={npriv} pub={npub}")
opriv = opub = None
if old: opriv, opub = ips(old); print(f"old {old.display_name} {old.lifecycle_state} priv={opriv} pub={opub}")
else: print("old instance not found")

if STEP in ("nlb", "all"):
    c2 = dict(cfg, region="ap-chuncheon-1"); nlb = oci.network_load_balancer.NetworkLoadBalancerClient(c2)
    lbs = [l for l in nlb.list_network_load_balancers(COMP).data.items if l.display_name == "jp3-front2"]
    if len(lbs) != 1: print("jp3-front2 not found"); sys.exit(1)
    lb = nlb.get_network_load_balancer(lbs[0].id).data
    def wait(wr):
        for _ in range(60):
            s = nlb.get_work_request(wr).data.status
            if s in ("SUCCEEDED", "FAILED"): return s
            time.sleep(5)
        return "TIMEOUT"
    for bs_name, bs in lb.backend_sets.items():
        cur = [b for b in bs.backends]
        print(f"backend set {bs_name}: {[(b.ip_address, b.port) for b in cur]}")
        port = cur[0].port if cur else 443
        if not any(b.ip_address == npriv for b in cur):
            r = nlb.create_backend(lb.id, bs_name, oci.network_load_balancer.models.CreateBackendDetails(ip_address=npriv, port=port, weight=1))
            print("add", npriv, port, wait(r.headers["opc-work-request-id"]))
        for b in cur:
            if b.ip_address != npriv and (opriv is None or b.ip_address == opriv):
                r = nlb.delete_backend(lb.id, bs_name, b.name)
                print("remove", b.name, wait(r.headers["opc-work-request-id"]))
    for _ in range(24):
        h = {n: nlb.get_backend_set_health(lb.id, n).data.status for n in lb.backend_sets}
        print("health", h)
        if all(v == "OK" for v in h.values()): break
        time.sleep(10)

if STEP in ("terminate", "all"):
    if not old: print("nothing to terminate"); sys.exit(0)
    if old.display_name != OLD_NAME or opub != OLD_IP or (old.shape_config.ocpus or 0) >= 4:
        print("safety check failed -> not terminating"); sys.exit(1)
    cc.terminate_instance(old.id, preserve_boot_volume=False)
    print(f"terminate requested for {old.display_name} {opub}")
    for _ in range(30):
        s = cc.get_instance(old.id).data.lifecycle_state; print("state", s)
        if s == "TERMINATED": break
        time.sleep(10)
