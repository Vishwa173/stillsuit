#!/usr/bin/env bash
# Create the Stillsuit lab VM on the Fedora laptop (guide §16 step 1).
# Needs: libvirt access (user in the `libvirt` group), a downloaded Fedora Cloud qcow2.
set -euo pipefail
cd "$(dirname "$0")"
IMG=${IMG:-$HOME/vms/stillsuit/base.qcow2}
KEY=${KEY:-$HOME/.ssh/stillsuit_lab}
NAME=stillsuit-lab
export LIBVIRT_DEFAULT_URI=qemu:///system

[ -f "$KEY" ] || ssh-keygen -t ed25519 -N '' -C stillsuit-lab -f "$KEY"   # lab-only key

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
sed "s|@SSH_KEY@|$(cat "$KEY.pub")|" user-data.tmpl |
  awk -v f=labguard.nft '/^@LABGUARD@$/{while((getline l<f)>0) print "      " l; next} {print}' > "$work/user-data"

virsh pool-info default >/dev/null 2>&1 || {
  virsh pool-define-as default dir --target /var/lib/libvirt/images; virsh pool-start default; virsh pool-autostart default; }

# copy the cloud image into the pool, then grow it
size=$(stat -c %s "$IMG")
virsh vol-create-as default $NAME.qcow2 "$size" --format qcow2
virsh vol-upload --pool default $NAME.qcow2 "$IMG"
virsh vol-resize --pool default $NAME.qcow2 40G

virt-install --name $NAME --memory 6144 --vcpus 4 --cpu host-passthrough \
  --osinfo fedora-unknown --import \
  --disk vol=default/$NAME.qcow2,bus=virtio \
  --cloud-init user-data="$work/user-data" \
  --network network=default,model=virtio \
  --graphics none --noautoconsole
echo "created $NAME. First boot installs packages, then the VM POWERS OFF (virt-install does that after cloud-init). Start it: virsh start $NAME"
