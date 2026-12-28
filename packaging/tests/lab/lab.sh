#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Lab-VM lifecycle runner: gated disposable imv-* VMs, lifecycle and MAC checks, reboot re-test, cleanup
# Implements: ADR-047
#
# meta:type="test"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — lab VM orchestration
# =============================================================================
# Lab-VM lifecycle tests, one command per environment. Runs on the operator machine that holds
# the lab SSH key; drives libvirt on the KVM host over SSH and reaches the VMs through it.
#
#   lab.sh gate                         pre-start gate (exit 0 = may start a VM)
#   lab.sh run el9|el10|u24 ARTIFACTS   gate, create, lifecycle + disk-full + MAC, reboot,
#                                       re-test, collect logs, destroy (one command)
#   lab.sh build-rpm ARTIFACTS          build the RPM in a throwaway imv-el9 VM (no rpmbuild on
#                                       the KVM host); writes it next to the DEB
#   lab.sh destroy NAME                 remove one imv-* VM and exactly its volumes
#   lab.sh create ENV | screenshot NAME diagnostics (gated create; boot screen as PPM)
#
# Environment: LAB_HOST (SSH destination of the KVM host, required), LAB_KEY (private key),
# LAB_OUT (log directory, default ./lab-results), LAB_GATE_WAIT (seconds, default 7200).
# Rules: only VMs named imv-*; copy-on-write overlays over read-only base images; at most two
# running; 2 vCPU / 2 GiB each; every remote command has a timeout; known hosts go to a per-run
# file; nothing on the VMs needs credentials; MAC is never disabled. The guest CPU is the host
# CPU (EL9 needs x86-64-v2 and EL10 x86-64-v3; the generic default model boots neither).
set -eu
unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
tests=$(dirname "$here")
pkgdir=$(dirname "$tests")
: "${LAB_HOST:?set LAB_HOST to the SSH destination of the KVM host}"
: "${LAB_KEY:?set LAB_KEY to the lab SSH private key (its .pub must sit next to it)}"
LAB_OUT=${LAB_OUT:-$PWD/lab-results}
LAB_GATE_WAIT=${LAB_GATE_WAIT:-7200}
BASE=/var/lib/libvirt/images/_base
QUIET=${LAB_QUIET_FILE:-/var/lib/libvirt/images/NFTBAN_QUIET}
POOL=default
VMUSER=imvlab
RUN=$(mktemp -d "${TMPDIR:-/tmp}/imvscan-lab.XXXXXX")
trap 'rm -rf "$RUN"' EXIT INT TERM
KH=$RUN/known_hosts
: > "$KH"
SSHO="-o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR"
die() { echo "lab.sh: $*" >&2; exit 1; }

# shellcheck disable=SC2086  # option string
host() { timeout "${T:-120}" ssh $SSHO "$LAB_HOST" "$@"; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
vm() { ip=$1; shift; timeout "${T:-600}" ssh $SSHO -i "$LAB_KEY" -J "$LAB_HOST" "$VMUSER@$ip" "$@"; }
# shellcheck disable=SC2086  # option string or word list, split on purpose
vm_put() { ip=$1; src=$2; dst=$3; tar -C "$(dirname "$src")" -cf - "$(basename "$src")" | timeout 600 ssh $SSHO -i "$LAB_KEY" -J "$LAB_HOST" "$VMUSER@$ip" "tar -xf - -C $dst"; }
virsh_() { host virsh -c qemu:///system "$@"; }

image_of() {
    case $1 in
        el9) echo "Rocky-9-GenericCloud-Base.latest.x86_64.qcow2 0" ;;
        el10) echo "AlmaLinux-10-GenericCloud-latest.x86_64.qcow2 1" ;;
        u24) echo "ubuntu-24.04-server-cloudimg-amd64.img 0" ;;
        *) die "unknown environment $1 (el9, el10, u24)" ;;
    esac
}

# Pre-start gate: shared-host quiet marker, memory, load, swap. Exit 0 = may start.
gate_once() { T=60 host sh -s -- "$QUIET" < "$here/gate.sh"; }
gate() { # retries every 10 min up to LAB_GATE_WAIT; exit 3 = NOT_EXECUTED
    waited=0
    while :; do
        if gate_once; then echo "gate: PASS"; return 0; fi
        [ "$waited" -lt "$LAB_GATE_WAIT" ] || { echo "gate: still closed after ${waited}s: lab-VM cases NOT_EXECUTED"; return 3; }
        sleep 600
        waited=$((waited + 600))
    done
}

create() { # name env
    name=$1
    case $name in imv-*) ;; *) die "refusing a VM name outside imv-*: $name" ;; esac
    # shellcheck disable=SC2046  # two fields
    set -- $(image_of "$2")
    img=$1 uefi=$2
    virsh_ dominfo "$name" > /dev/null 2>&1 && die "$name already exists (destroy it first)"
    gate || exit 3
    host test -r "$BASE/$img" || die "base image $img missing"
    pub=$(cat "$LAB_KEY.pub")
    cat > "$RUN/user-data" <<EOF
#cloud-config
users:
  - name: $VMUSER
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys: ["$pub"]
ssh_pwauth: false
EOF
    printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$name" "$(date +%s)" "$name" > "$RUN/meta-data"
    rd=imvscan-lab-$name
    host "rm -rf ~/$rd && mkdir -p ~/$rd"
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    tar -C "$RUN" -cf - user-data meta-data | timeout 60 ssh $SSHO "$LAB_HOST" "tar -xf - -C ~/$rd && cloud-localds ~/$rd/seed.iso ~/$rd/user-data ~/$rd/meta-data"
    sz=$(host "stat -c %s ~/$rd/seed.iso")
    [ -n "$sz" ] || { host "rm -rf ~/$rd"; die "cloud-init seed not built for $name"; }
    # Copy-on-write overlay: the base image is only the read-only backing file. Volume XML with
    # a backing path, because the base directory is not a libvirt pool.
    printf '<volume><name>%s.qcow2</name><capacity unit="G">20</capacity><target><format type="qcow2"/></target><backingStore><path>%s</path><format type="qcow2"/></backingStore></volume>\n' \
        "$name" "$BASE/$img" > "$RUN/vol.xml"
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    timeout 60 ssh $SSHO "$LAB_HOST" "cat > ~/$rd/vol.xml" < "$RUN/vol.xml" || { host "rm -rf ~/$rd"; die "cannot stage the volume XML"; }
    if ! host "virsh -c qemu:///system vol-create $POOL ~/$rd/vol.xml" > /dev/null; then
        host "rm -rf ~/$rd"; destroy "$name"; die "overlay volume for $name not created"
    fi
    if ! virsh_ vol-create-as "$POOL" "$name-seed.iso" "$sz" --format raw > /dev/null ||
        ! host "virsh -c qemu:///system vol-upload --pool $POOL $name-seed.iso ~/$rd/seed.iso"; then
        host "rm -rf ~/$rd"; destroy "$name"; die "seed volume for $name not created"
    fi
    host "rm -rf ~/$rd"
    extra=''
    [ "$uefi" = 1 ] && extra='--machine q35 --boot uefi'
    # shellcheck disable=SC2086  # optional machine options
    T=300 host virt-install --connect qemu:///system --name "$name" --memory 2048 --vcpus 2 --import \
        --disk "vol=$POOL/$name.qcow2,bus=virtio" --disk "vol=$POOL/$name-seed.iso,device=cdrom" \
        --cpu host-passthrough --osinfo detect=on,require=off --network network=default,model=virtio --graphics vnc,listen=127.0.0.1 --noautoconsole $extra > /dev/null ||
        { destroy "$name"; die "virt-install failed for $name"; }
    echo "lab.sh: created $name from $img"
}

vm_ip() { # name -> waits for an address and SSH
    k=0
    while [ $k -lt 60 ]; do
        ip=$(virsh_ domifaddr "$1" --source lease 2>/dev/null | awk '/ipv4/ {sub(/\/.*/, "", $4); print $4; exit}')
        if [ -n "$ip" ] && T=20 vm "$ip" true 2>/dev/null; then echo "$ip"; return 0; fi
        sleep 10; k=$((k + 1))
    done
    return 1
}

destroy() { # name: exact domain, its NVRAM and exactly its two volumes
    name=$1
    case $name in imv-*) ;; *) die "refusing to destroy outside imv-*: $name" ;; esac
    virsh_ destroy "$name" > /dev/null 2>&1 || true
    virsh_ undefine "$name" --nvram > /dev/null 2>&1 || virsh_ undefine "$name" > /dev/null 2>&1 || true
    virsh_ vol-delete --pool "$POOL" "$name.qcow2" > /dev/null 2>&1 || true
    virsh_ vol-delete --pool "$POOL" "$name-seed.iso" > /dev/null 2>&1 || true
    echo "lab.sh: destroyed $name"
}

stage_tests() { # ip artifacts
    # A new directory: mkdir without -p fails when the name exists.
    vm "$1" "mkdir /var/tmp/imvscan-lab-in" || die "cannot create the test directory in the VM"
    vm_put "$1" "$2" /var/tmp/imvscan-lab-in
    vm_put "$1" "$tests" /var/tmp/imvscan-lab-in
    vm_put "$1" "$pkgdir/rpm-build.sh" /var/tmp/imvscan-lab-in
    # lifecycle.sh runs the steps that this document describes.
    vm_put "$1" "$(dirname "$pkgdir")/docs/operations/DATABASE_MIGRATION.md" /var/tmp/imvscan-lab-in
}

run() { # env artifacts
    env=$1 art=$(cd "$2" && pwd)
    name=imv-$env
    out=$LAB_OUT/$name-$(date -u +%Y%m%dT%H%M%SZ)
    mkdir -p "$out"
    rc=0
    create "$name" "$env" || rc=$?
    if [ "$rc" -eq 3 ]; then echo "NOT_EXECUTED $name: pre-start gate closed" | tee "$out/verdict"; return 3; fi
    [ "$rc" -eq 0 ] || return "$rc"
    ip=$(vm_ip "$name") || { echo "PRECONDITION $name: no SSH within 10 min" | tee "$out/verdict"; destroy "$name"; return 4; }
    stage_tests "$ip" "$art"
    a=/var/tmp/imvscan-lab-in/$(basename "$art")
    r1=0; T=3600 vm "$ip" "sudo sh /var/tmp/imvscan-lab-in/tests/lab/inside.sh pre-reboot $a" > "$out/pre-reboot.log" 2>&1 || r1=$?
    T=120 vm "$ip" "sudo cat /var/tmp/imvscan-lab/lifecycle.log /var/tmp/imvscan-lab/diskfull.log /var/tmp/imvscan-lab/isolated-scan.log /var/tmp/imvscan-lab/cms-*.log" > "$out/suites.log" 2>&1 || true
    T=30 vm "$ip" "sudo systemctl reboot" > /dev/null 2>&1 || true
    sleep 20
    ip=$(vm_ip "$name") || { echo "TIMEOUT $name: no SSH after reboot" | tee -a "$out/verdict"; destroy "$name"; return 4; }
    r2=0; T=1800 vm "$ip" "sudo sh /var/tmp/imvscan-lab-in/tests/lab/inside.sh post-reboot $a" > "$out/post-reboot.log" 2>&1 || r2=$?
    T=120 vm "$ip" "sudo shutdown -h now" > /dev/null 2>&1 || true
    sleep 15
    destroy "$name"
    printf '%s pre-reboot exit %s; post-reboot exit %s\n' "$name" "$r1" "$r2" | tee "$out/verdict"
    tail -n 2 "$out/pre-reboot.log" "$out/post-reboot.log"
    [ "$r1" -eq 0 ] && [ "$r2" -eq 0 ]
}

build_rpm() { # artifacts
    art=$(cd "$1" && pwd)
    name=imv-el9
    rc=0; create "$name" el9 || rc=$?
    [ "$rc" -eq 0 ] || return "$rc"
    ip=$(vm_ip "$name") || { destroy "$name"; die "no SSH to the build VM"; }
    stage_tests "$ip" "$art"
    a=/var/tmp/imvscan-lab-in/$(basename "$art")
    T=900 vm "$ip" "sudo dnf -y -q install rpm-build && sh /var/tmp/imvscan-lab-in/rpm-build.sh $a/rpm-input /var/tmp/imvscan-lab-in/rpm" > "$RUN/b.log" 2>&1 || { cat "$RUN/b.log"; destroy "$name"; die "rpmbuild failed"; }
    # shellcheck disable=SC2086  # option string or word list, split on purpose
    timeout 300 ssh $SSHO -i "$LAB_KEY" -J "$LAB_HOST" "$VMUSER@$ip" "cd /var/tmp/imvscan-lab-in/rpm && tar -cf - imvscan-*.rpm" | tar -xf - -C "$art"
    for v in previous fail-preinst fail-postinst; do
        [ -d "$art/test/$v/rpm-input" ] || continue
        T=600 vm "$ip" "sh /var/tmp/imvscan-lab-in/rpm-build.sh $a/test/$v/rpm-input /var/tmp/imvscan-lab-in/rpm-$v" > /dev/null 2>&1
        # shellcheck disable=SC2086  # option string or word list, split on purpose
        timeout 300 ssh $SSHO -i "$LAB_KEY" -J "$LAB_HOST" "$VMUSER@$ip" "cd /var/tmp/imvscan-lab-in/rpm-$v && tar -cf - imvscan-*.rpm" | tar -xf - -C "$art/test/$v"
    done
    T=60 vm "$ip" "sudo shutdown -h now" > /dev/null 2>&1 || true
    sleep 10
    destroy "$name"
    "$pkgdir/sums.sh" "$art"
}

cmd=${1:-}
case $cmd in
    gate) gate ;;
    run) run "${2:?env}" "${3:?artifacts}" ;;
    build-rpm) build_rpm "${2:?artifacts}" ;;
    create) create "imv-${2:?env}" "$2" ;;   # diagnostics: create only, destroy with `destroy`
    screenshot) # diagnostics: boot screen of an imv-* VM as PPM on stdout
        case ${2:?name} in imv-*) ;; *) die "refusing outside imv-*" ;; esac
        host "f=\$(mktemp) && virsh -c qemu:///system screenshot $2 \$f >/dev/null && cat \$f; rm -f \$f" ;;
    destroy) destroy "${2:?name}" ;;
    *) sed -n '2,20p' "$0"; exit 2 ;;
esac
