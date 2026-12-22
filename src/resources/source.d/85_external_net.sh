#!/igloo/utils/busybox sh

if [ ! -z "${IGLOO_EXT_MAC}" ]; then
  ext_iface=""
  for iface in $(/igloo/utils/busybox ls /sys/class/net); do
      if [ "$(/igloo/utils/busybox cat /sys/class/net/$iface/address)" = "${IGLOO_EXT_MAC}" ]; then
        ext_iface="$iface"
        break
      fi
  done
  if [ -n "$ext_iface" ]; then
    /igloo/utils/busybox ip addr add 10.0.2.15/24 dev $ext_iface
    /igloo/utils/busybox ip route add default via 10.0.2.2
    echo "[IGLOO INIT] Found interface $ext_iface with MAC $IGLOO_EXT_MAC and configured with IP 10.0.2.15/24"
  else
    # Without this check the last interface in the list got the address.
    echo "[IGLOO INIT] ERROR: no interface has MAC $IGLOO_EXT_MAC; network.external is not set up"
  fi
fi
