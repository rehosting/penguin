#!/igloo/utils/busybox sh

if [ ! -z "${IGLOO_EXT_MAC}" ]; then
  ext_iface=""
  for iface in $(/igloo/utils/busybox ls /sys/class/net); do
      if [ "$(/igloo/utils/busybox cat /sys/class/net/$iface/address)" = "${IGLOO_EXT_MAC}" ]; then
        ext_iface="$iface"
        break
      fi
  done
  if [ -z "$ext_iface" ]; then
    # Without this check the last interface in the list got the address.
    echo "[IGLOO INIT] ERROR: no interface has MAC $IGLOO_EXT_MAC; network.external is not set up"
  # The route can only be added while the interface is up.
  elif /igloo/utils/busybox ip link set $ext_iface up &&
       /igloo/utils/busybox ip addr add 10.0.2.15/24 dev $ext_iface &&
       /igloo/utils/busybox ip route add default via 10.0.2.2 dev $ext_iface; then
    echo "[IGLOO INIT] Found interface $ext_iface with MAC $IGLOO_EXT_MAC and configured with IP 10.0.2.15/24"
  else
    echo "[IGLOO INIT] ERROR: could not configure $ext_iface (MAC $IGLOO_EXT_MAC); network.external is not set up"
  fi
fi
