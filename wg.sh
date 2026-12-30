#!/usr/bin/env bash
set -euo pipefail

WG_DIR="/etc/wireguard"

detect_interfaces() {
  local ifaces=()
  if [[ -d "${WG_DIR}" ]]; then
    while IFS= read -r -d '' f; do
      ifaces+=("$(basename "${f%.conf}")")
    done < <(find "${WG_DIR}" -maxdepth 1 -name '*.conf' -print0 2>/dev/null | sort -z)
  fi
  if command -v wg >/dev/null 2>&1; then
    for i in $(wg show interfaces 2>/dev/null || true); do
      [[ " ${ifaces[*]-} " == *" ${i} "* ]] || ifaces+=("${i}")
    done
  fi
  printf '%s\n' "${ifaces[@]-}"
}

if [[ -z "${WG_IF:-}" ]]; then
  mapfile -t _detected_ifs < <(detect_interfaces)
  if [[ "${#_detected_ifs[@]}" -eq 1 && -n "${_detected_ifs[0]}" ]]; then
    WG_IF="${_detected_ifs[0]}"
  else
    WG_IF="wg0"
  fi
fi

WG_CONF="${WG_DIR}/${WG_IF}.conf"
META_FILE="${WG_DIR}/${WG_IF}.meta"
PEERS_DIR="${WG_DIR}/${WG_IF}-peers"
DROPIN_DIR="/etc/systemd/system/wg-quick@${WG_IF}.service.d"
DROPIN_FILE="${DROPIN_DIR}/override.conf"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo -e "${RED}Error:${NC} Please run as root (sudo $0)" >&2
    exit 1
  fi
}

pause() {
  echo
  read -rp "Press Enter to return to menu..." _
}

http_get_v4() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -4 -fsS --max-time 3 "${url}" 2>/dev/null | tr -d '[:space:]'
  elif command -v wget >/dev/null 2>&1; then
    wget -4 -qO- --timeout=3 "${url}" 2>/dev/null | tr -d '[:space:]'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import urllib.request; print(urllib.request.urlopen('${url}', timeout=3).read().decode().strip())" 2>/dev/null || true
  fi
}

detect_public_ip() {
  local ip="" u
  for u in "https://api4.ipify.org" "https://ipv4.icanhazip.com" "https://ifconfig.me/ip"; do
    ip="$(http_get_v4 "${u}" || true)"
    if [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      echo "${ip}"
      return 0
    fi
  done
  ip -4 -o addr show scope global 2>/dev/null | awk '!/ (10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/{split($4,a,"/"); print a[1]; exit}'
}

detect_public_ipv6() {
  local ip6=""
  if command -v curl >/dev/null 2>&1; then
    ip6="$(curl -6 -fsS --max-time 3 "https://api64.ipify.org" 2>/dev/null | tr -d '[:space:]' || true)"
  fi
  [[ "${ip6}" == *:* ]] && echo "${ip6}" || true
}

detect_wan_if() {
  ip -4 route show default 2>/dev/null | awk '{print $5; exit}' || \
    ip -6 route show default 2>/dev/null | awk '{print $5; exit}'
}

detect_wg_addr() {
  local addr=""
  addr="$(ip -4 -o addr show dev "${WG_IF}" 2>/dev/null | awk '{print $4}' | paste -sd, - || true)"
  if [[ -z "${addr}" && -f "${META_FILE}" ]]; then
    addr="$(awk -F= '/^ADDRESS=/{gsub(/"/,"",$2); print $2}' "${META_FILE}" || true)"
  fi
  if [[ -z "${addr}" && -f "${WG_CONF}" ]]; then
    addr="$(awk -F= '/^Address[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2; exit}' "${WG_CONF}" || true)"
  fi
  echo "${addr:-none}"
}

detect_wg_backend() {
  if [[ -d /sys/module/wireguard ]] || modprobe -n wireguard >/dev/null 2>&1; then
    echo "kernel"
  elif command -v wireguard-go >/dev/null 2>&1; then
    echo "wireguard-go"
  elif command -v boringtun >/dev/null 2>&1; then
    echo "boringtun"
  else
    echo "missing"
  fi
}

detect_firewall() {
  local backends=()
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "active"; then
    backends+=("ufw")
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    backends+=("firewalld")
  fi
  if command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -q "table "; then
    backends+=("nftables")
  fi
  if command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -q -- "-A "; then
    backends+=("iptables")
  fi
  if [[ "${#backends[@]}" -eq 0 ]]; then
    echo "none/unknown"
  else
    local IFS=","; echo "${backends[*]}"
  fi
}

port_rule_present() {
  local port="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qE "\b${port}/udp\b"; then
    return 0
  fi
  if command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -qE "dport\s+${port}\b"; then
    return 0
  fi
  if command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -qE -- "--dport ${port}\b"; then
    return 0
  fi
  return 1
}

detect_free_subnet() {
  local used_routes
  used_routes="$(ip -4 route show 2>/dev/null | awk '{print $1}')"
  local candidate oct2 oct3
  for oct2 in 10 42 66 88; do
    for oct3 in 0 10 20 30 77 99; do
      candidate="10.${oct2}.${oct3}.0/24"
      if ! grep -qF "${candidate}" <<< "${used_routes}"; then
        echo "${candidate}"
        return 0
      fi
    done
  done
  echo "192.168.200.0/24"
}

detect_ip_forward() {
  sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "0"
}

detect_hostname() {
  hostname -s 2>/dev/null || uname -n
}

install_deps() {
  export DEBIAN_FRONTEND=noninteractive
  local pkgs=(wireguard-tools iproute2 ca-certificates)
  command -v curl >/dev/null 2>&1 || pkgs+=(curl)
  echo -e "${CYAN}Installing Debian packages (${pkgs[*]})...${NC}"
  apt-get update -qq
  apt-get install -y -qq "${pkgs[@]}"
  mkdir -p "${WG_DIR}" "${PEERS_DIR}"
  chmod 700 "${WG_DIR}" "${PEERS_DIR}"
}

is_enabled() { systemctl is-enabled "wg-quick@${WG_IF}" 2>/dev/null || echo "not-found"; }
is_active()  { systemctl is-active  "wg-quick@${WG_IF}" 2>/dev/null || echo "inactive"; }
has_restart_on_fail() {
  [[ -f "${DROPIN_FILE}" ]] && grep -q "Restart=on-failure" "${DROPIN_FILE}" && echo "on" || echo "off"
}
get_role() {
  [[ -f "${META_FILE}" ]] && awk -F= '/^ROLE=/{gsub(/"/,"",$2); print $2}' "${META_FILE}" || echo "unconfigured"
}

apply_systemd_policy() {
  local autostart="$1" restart_fail="$2"
  mkdir -p "${DROPIN_DIR}"
  if [[ "${restart_fail}" == "on" ]]; then
    cat > "${DROPIN_FILE}" <<EOF
[Service]
Restart=on-failure
RestartSec=5s
EOF
  else
    rm -f "${DROPIN_FILE}"
    rmdir --ignore-fail-on-non-empty "${DROPIN_DIR}" 2>/dev/null || true
  fi
  systemctl daemon-reload
  if [[ "${autostart}" == "on" ]]; then
    systemctl enable "wg-quick@${WG_IF}" >/dev/null 2>&1 || true
  else
    systemctl disable "wg-quick@${WG_IF}" >/dev/null 2>&1 || true
  fi
}

ensure_keys() {
  local priv="${WG_DIR}/${WG_IF}.key" pub="${WG_DIR}/${WG_IF}.pub"
  if [[ ! -f "${priv}" ]]; then
    umask 077
    wg genkey > "${priv}"
    wg pubkey < "${priv}" > "${pub}"
    chmod 600 "${priv}"
    chmod 644 "${pub}"
  fi
}

render_server_conf() {
  # shellcheck disable=SC1090
  source "${META_FILE}"
  local priv wan_if
  priv="$(cat "${WG_DIR}/${WG_IF}.key")"
  wan_if="$(detect_wan_if)"

  cat > "${WG_CONF}" <<EOF
[Interface]
Address = ${ADDRESS}
ListenPort = ${LISTEN_PORT}
PrivateKey = ${priv}
SaveConfig = false
EOF

  if [[ "${NAT_FORWARD:-0}" == "1" && -n "${wan_if}" ]]; then
    cat >> "${WG_CONF}" <<EOF
PreUp = sysctl -w net.ipv4.ip_forward=1 >/dev/null
PostUp = iptables -t nat -A POSTROUTING -s ${SUBNET} -o ${wan_if} -j MASQUERADE; iptables -A FORWARD -i ${WG_IF} -j ACCEPT; iptables -A FORWARD -o ${WG_IF} -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s ${SUBNET} -o ${wan_if} -j MASQUERADE; iptables -D FORWARD -i ${WG_IF} -j ACCEPT; iptables -D FORWARD -o ${WG_IF} -j ACCEPT
EOF
  fi

  for pf in "${PEERS_DIR}"/*.peer; do
    [[ -e "${pf}" ]] || continue
    # shellcheck disable=SC1090
    source "${pf}"
    cat >> "${WG_CONF}" <<EOF

# Node: ${NAME}
[Peer]
PublicKey = ${PUBKEY}
AllowedIPs = ${IP}/32
EOF
  done
  chmod 600 "${WG_CONF}"
}

next_free_ip() {
  local prefix="$1" used i cand
  used="$(awk -F= '/^IP=/{gsub(/"/,"",$2); print $2}' "${PEERS_DIR}"/*.peer 2>/dev/null || true)"
  for i in $(seq 2 254); do
    cand="${prefix}.${i}"
    grep -qx "${cand}" <<< "${used}" || { echo "${cand}"; return 0; }
  done
  return 1
}

action_install_server() {
  install_deps
  ensure_keys

  local detected_ip free_sub default_prefix default_addr fwd_cur fw_stack
  detected_ip="$(detect_public_ip || true)"
  free_sub="$(detect_free_subnet)"
  default_prefix="${free_sub%.*}"
  default_addr="${default_prefix}.1/24"
  fwd_cur="$(detect_ip_forward)"
  fw_stack="$(detect_firewall)"

  echo
  if [[ -n "${detected_ip}" ]]; then
    read -rp "Server public IP or DNS [${detected_ip}]: " pub_endpoint
    pub_endpoint="${pub_endpoint:-${detected_ip}}"
  else
    read -rp "Server public IP or DNS: " pub_endpoint
  fi

  read -rp "Subnet CIDR [${free_sub}]: " subnet; subnet="${subnet:-${free_sub}}"
  local prefix="${subnet%.*}"
  read -rp "Server WG IP/mask [${prefix}.1/24]: " addr; addr="${addr:-${prefix}.1/24}"
  read -rp "Listen UDP port [51820]: " port; port="${port:-51820}"

  local nat_default="N"
  [[ "${fwd_cur}" == "1" ]] && nat_default="y"
  read -rp "Enable NAT/IP forward (ip_forward=${fwd_cur})? [y/N/auto=${nat_default}]: " nat_ans
  local nat_fwd=0
  case "${nat_ans,,}" in
    y|yes) nat_fwd=1 ;;
    "" ) [[ "${nat_default}" == "y" ]] && nat_fwd=1 ;;
  esac

  read -rp "Auto-start on boot? [Y/n]: " boot_ans
  local autostart="on"; [[ "${boot_ans,,}" == "n" ]] && autostart="off"
  read -rp "Restart on failure (systemd)? [Y/n]: " rst_ans
  local restart_fail="on"; [[ "${rst_ans,,}" == "n" ]] && restart_fail="off"

  cat > "${META_FILE}" <<EOF
ROLE="server"
ENDPOINT="${pub_endpoint}"
SUBNET="${subnet}"
SUBNET_PREFIX="${prefix}"
ADDRESS="${addr}"
LISTEN_PORT="${port}"
NAT_FORWARD="${nat_fwd}"
EOF
  chmod 600 "${META_FILE}"

  render_server_conf
  apply_systemd_policy "${autostart}" "${restart_fail}"
  systemctl restart "wg-quick@${WG_IF}"

  if ! port_rule_present "${port}"; then
    echo -e "${YELLOW}Firewall (${fw_stack}): no rule detected for UDP ${port}.${NC}"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "active"; then
      read -rp "Open UDP ${port} in ufw now? [Y/n]: " ufw_ans
      [[ "${ufw_ans,,}" != "n" ]] && ufw allow "${port}/udp"
    fi
  fi

  echo -e "${GREEN}Server initialized!${NC}"
  echo -e "Public Key : ${BOLD}$(cat "${WG_DIR}/${WG_IF}.pub")${NC}"
  echo -e "Endpoint   : ${BOLD}${pub_endpoint}:${port}${NC}"
  pause
}

action_install_client() {
  install_deps
  ensure_keys

  local free_sub def_ip
  free_sub="$(detect_free_subnet)"
  def_ip="${free_sub%.*}.2/24"

  echo
  read -rp "This node WG IP/mask [${def_ip}]: " addr; addr="${addr:-${def_ip}}"
  read -rp "Mother/Server Public Key: " server_pub
  read -rp "Mother/Server Endpoint (IP:PORT): " server_ep
  read -rp "AllowedIPs [${free_sub}]: " allowed; allowed="${allowed:-${free_sub}}"
  read -rp "PersistentKeepalive seconds [25]: " keepalive; keepalive="${keepalive:-25}"

  read -rp "Auto-start on boot? [Y/n]: " boot_ans
  local autostart="on"; [[ "${boot_ans,,}" == "n" ]] && autostart="off"
  read -rp "Restart on failure (systemd)? [Y/n]: " rst_ans
  local restart_fail="on"; [[ "${rst_ans,,}" == "n" ]] && restart_fail="off"

  local priv; priv="$(cat "${WG_DIR}/${WG_IF}.key")"
  cat > "${META_FILE}" <<EOF
ROLE="client"
ADDRESS="${addr}"
SERVER_ENDPOINT="${server_ep}"
EOF
  chmod 600 "${META_FILE}"

  cat > "${WG_CONF}" <<EOF
[Interface]
Address = ${addr}
PrivateKey = ${priv}
SaveConfig = false

[Peer]
PublicKey = ${server_pub}
Endpoint = ${server_ep}
AllowedIPs = ${allowed}
PersistentKeepalive = ${keepalive}
EOF
  chmod 600 "${WG_CONF}"

  apply_systemd_policy "${autostart}" "${restart_fail}"
  systemctl restart "wg-quick@${WG_IF}"

  echo -e "${GREEN}Client node configured and started!${NC}"
  echo -e "Public Key : ${BOLD}$(cat "${WG_DIR}/${WG_IF}.pub")${NC}"
  pause
}

action_add_peer() {
  [[ "$(get_role)" == "server" ]] || { echo -e "${RED}Not a server node.${NC}"; pause; return; }
  # shellcheck disable=SC1090
  source "${META_FILE}"
  local def_name def_ip
  def_name="$(detect_hostname)"
  def_ip="$(next_free_ip "${SUBNET_PREFIX}")"

  read -rp "Peer name [${def_name}]: " pname; pname="${pname:-${def_name}}"
  read -rp "Peer Public Key: " ppk
  [[ -z "${ppk}" ]] && { echo "Public key required."; pause; return; }
  read -rp "Assign IP [${def_ip}]: " pip; pip="${pip:-${def_ip}}"

  cat > "${PEERS_DIR}/${pname}.peer" <<EOF
NAME="${pname}"
IP="${pip}"
PUBKEY="${ppk}"
EOF
  chmod 600 "${PEERS_DIR}/${pname}.peer"
  render_server_conf
  wg syncconf "${WG_IF}" <(wg-quick strip "${WG_IF}")
  echo -e "${GREEN}Peer '${pname}' (${pip}) added and hot-reloaded.${NC}"
  pause
}

action_remove_peer() {
  [[ "$(get_role)" == "server" ]] || { echo -e "${RED}Not a server node.${NC}"; pause; return; }
  ls -1 "${PEERS_DIR}" 2>/dev/null | sed 's/\.peer$//' || echo "(none)"
  read -rp "Peer name to remove: " pname
  if [[ -f "${PEERS_DIR}/${pname}.peer" ]]; then
    rm -f "${PEERS_DIR}/${pname}.peer"
    render_server_conf
    wg syncconf "${WG_IF}" <(wg-quick strip "${WG_IF}")
    echo -e "${GREEN}Peer '${pname}' removed.${NC}"
  else
    echo -e "${RED}Peer not found.${NC}"
  fi
  pause
}

action_list_peers() {
  echo -e "${CYAN}=== Peers (${WG_IF}) — Local WG IP: $(detect_wg_addr) ===${NC}"
  printf "  %-16s %-15s %-18s %-12s %-12s %-12s %s\n" \
    "PEER" "WG IP" "ENDPOINT" "HANDSHAKE" "RX" "TX" "KEY"
  local found=0
  if [[ -d "${PEERS_DIR}" ]]; then
    for pf in "${PEERS_DIR}"/*.peer; do
      [[ -e "${pf}" ]] || continue
      found=1
      local NAME="" IP="" PUBKEY=""
      # shellcheck disable=SC1090
      source "${pf}"
      local hs="never" rx="0.00 MiB" tx="0.00 MiB" ep="(none)"
      if command -v wg >/dev/null 2>&1 && ip link show "${WG_IF}" >/dev/null 2>&1; then
        local dump_line
        dump_line="$(wg show "${WG_IF}" dump 2>/dev/null | awk -F'\t' -v pk="${PUBKEY}" 'NR>1 && $1==pk {print $3"\t"$5"\t"$6"\t"$7; exit}')"
        if [[ -n "${dump_line}" ]]; then
          IFS=$'\t' read -r ep hs_epoch rx_b tx_b <<< "${dump_line}"
          [[ -z "${ep}" || "${ep}" == "(none)" ]] && ep="(none)"
          if [[ "${hs_epoch:-0}" -gt 0 ]]; then
            hs="$(( $(date +%s) - hs_epoch ))s ago"
          fi
          rx="$(awk -v b="${rx_b:-0}" 'BEGIN { printf "%.2f MiB", b/1048576 }')"
          tx="$(awk -v b="${tx_b:-0}" 'BEGIN { printf "%.2f MiB", b/1048576 }')"
        fi
      fi
      printf "  %-16s %-15s %-18s %-12s %-12s %-12s %s\n" \
        "${NAME}" "${IP}" "${ep}" "${hs}" "${rx}" "${tx}" "${PUBKEY:0:12}..."
    done
  fi
  if [[ "${found}" -eq 0 ]]; then
    if command -v wg >/dev/null 2>&1 && ip link show "${WG_IF}" >/dev/null 2>&1; then
      local now
      now="$(date +%s)"
      while IFS=$'\t' read -r pubkey _ endpoint allowed_ips handshake rx tx _; do
        [[ -z "${pubkey}" ]] && continue
        found=1
        local hs="never"
        [[ "${handshake:-0}" -gt 0 ]] && hs="$((now - handshake))s ago"
        local rx_m tx_m
        rx_m="$(awk -v b="${rx:-0}" 'BEGIN { printf "%.2f MiB", b/1048576 }')"
        tx_m="$(awk -v b="${tx:-0}" 'BEGIN { printf "%.2f MiB", b/1048576 }')"
        printf "  %-16s %-15s %-18s %-12s %-12s %-12s %s\n" \
          "server" "${allowed_ips}" "${endpoint}" "${hs}" "${rx_m}" "${tx_m}" "${pubkey:0:12}..."
      done < <(wg show "${WG_IF}" dump 2>/dev/null | tail -n +2 || true)
    fi
  fi
  [[ "${found}" -eq 0 ]] && echo -e "${YELLOW}No peers configured.${NC}"
  pause
}

action_toggle_autostart() {
  if [[ "$(is_enabled)" == "enabled" ]]; then
    systemctl disable "wg-quick@${WG_IF}"
    echo -e "${YELLOW}Auto-start on boot: OFF${NC}"
  else
    systemctl enable "wg-quick@${WG_IF}"
    echo -e "${GREEN}Auto-start on boot: ON${NC}"
  fi
  pause
}

action_toggle_restart_on_fail() {
  local boot="off"
  [[ "$(is_enabled)" == "enabled" ]] && boot="on"
  if [[ "$(has_restart_on_fail)" == "on" ]]; then
    apply_systemd_policy "${boot}" "off"
    echo -e "${YELLOW}Restart on failure: OFF${NC}"
  else
    apply_systemd_policy "${boot}" "on"
    echo -e "${GREEN}Restart on failure: ON${NC}"
  fi
  pause
}

action_delete_all() {
  echo -e "${RED}WARNING:${NC} Stop ${WG_IF}, remove systemd overrides, delete keys/configs for ${WG_IF}."
  read -rp "Type YES to confirm: " confirm
  [[ "${confirm}" == "YES" ]] || { echo "Cancelled."; pause; return; }
  systemctl stop "wg-quick@${WG_IF}" 2>/dev/null || true
  systemctl disable "wg-quick@${WG_IF}" 2>/dev/null || true
  rm -rf "${DROPIN_DIR}"
  systemctl daemon-reload
  rm -f "${WG_CONF}" "${META_FILE}" "${WG_DIR}/${WG_IF}.key" "${WG_DIR}/${WG_IF}.pub"
  rm -rf "${PEERS_DIR}"
  read -rp "Purge wireguard-tools via apt? [y/N]: " purge_ans
  [[ "${purge_ans,,}" == "y" ]] && apt-get purge -y wireguard-tools
  echo -e "${GREEN}WireGuard (${WG_IF}) removed.${NC}"
  pause
}

action_test_connection() {
  echo -e "${CYAN}=== WireGuard Connection Check (${WG_IF}) ===${NC}"

  if ! command -v wg >/dev/null 2>&1; then
    echo -e "${RED}wg not installed.${NC}"
    pause; return
  fi

  if ! ip link show "${WG_IF}" >/dev/null 2>&1; then
    echo -e "${RED}Interface ${WG_IF} is DOWN or missing.${NC}"
    pause; return
  fi

  local local_ip
  local_ip="$(detect_wg_addr)"
  echo -e "Local WG IP : ${BOLD}${local_ip}${NC}"

  local now peer_count=0
  now="$(date +%s)"

  while IFS=$'\t' read -r pubkey _ endpoint allowed_ips handshake rx tx keepalive; do
    [[ -z "${pubkey}" ]] && continue
    peer_count=$((peer_count + 1))

    local age_str="never"
    local hs_ok=0
    if [[ "${handshake}" =~ ^[0-9]+$ && "${handshake}" -gt 0 ]]; then
      local age=$((now - handshake))
      age_str="${age}s ago"
      [[ "${age}" -lt 180 ]] && hs_ok=1
    fi

    local rx_mb tx_mb
    rx_mb="$(awk -v b="${rx:-0}" 'BEGIN { printf "%.2f MiB", b/1048576 }')"
    tx_mb="$(awk -v b="${tx:-0}" 'BEGIN { printf "%.2f MiB", b/1048576 }')"

    echo
    echo -e "Peer #${peer_count}: ${BOLD}${pubkey:0:12}...${NC}"
    echo -e "  Endpoint   : ${endpoint}"
    echo -e "  AllowedIPs : ${allowed_ips}"
    if [[ "${hs_ok}" -eq 1 ]]; then
      echo -e "  Handshake  : ${GREEN}${age_str}${NC}"
    else
      echo -e "  Handshake  : ${YELLOW}${age_str}${NC}"
    fi
    echo -e "  Transfer   : RX ${rx_mb} / TX ${tx_mb}"

    local target_ip=""
    local cidr
    IFS=',' read -ra cidrs <<< "${allowed_ips}"
    for cidr in "${cidrs[@]}"; do
      cidr="${cidr// /}"
      if [[ "${cidr}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/32$ ]]; then
        target_ip="${cidr%/*}"
        break
      elif [[ "${cidr}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/(24|16|8)$ && "$(get_role)" == "client" ]]; then
        local net_ip="${cidr%/*}"
        target_ip="${net_ip%.*}.1"
        break
      fi
    done

    if [[ -n "${target_ip}" ]]; then
      echo -n "  Ping ${target_ip} ... "
      if ping -c 2 -W 2 -I "${WG_IF}" "${target_ip}" >/dev/null 2>&1; then
        echo -e "${GREEN}OK${NC}"

        if ping -M do -s 1372 -c 1 -W 2 -I "${WG_IF}" "${target_ip}" >/dev/null 2>&1; then
          echo -e "  MTU (1372B) : ${GREEN}OK${NC}"
        else
          echo -e "  MTU (1372B) : ${YELLOW}fragmentation/drop suspected${NC}"
        fi
      else
        echo -e "${RED}FAIL${NC}"
      fi
    fi
  done < <(wg show "${WG_IF}" dump 2>/dev/null | tail -n +2 || true)

  if [[ "${peer_count}" -eq 0 ]]; then
    echo -e "${YELLOW}No peers configured on ${WG_IF}.${NC}"
  fi

  pause
}

draw_menu() {
  clear
  local active enabled rst role pub="none" ip4 ip6 wg_ip wan backend fw fwd
  active="$(is_active)"
  enabled="$(is_enabled)"
  rst="$(has_restart_on_fail)"
  role="$(get_role)"
  [[ -f "${WG_DIR}/${WG_IF}.pub" ]] && pub="$(cat "${WG_DIR}/${WG_IF}.pub")"
  ip4="$(detect_public_ip || true)"
  ip6="$(detect_public_ipv6 || true)"
  wg_ip="$(detect_wg_addr)"
  wan="$(detect_wan_if || true)"
  backend="$(detect_wg_backend)"
  fw="$(detect_firewall)"
  fwd="$(detect_ip_forward)"

  echo -e "${CYAN}======================================================${NC}"
  echo -e "     ${BOLD}WireGuard Manager (wg-ui)${NC} [${WG_IF}] (${backend})"
  echo -e "${CYAN}======================================================${NC}"
  echo -e " Role       : ${BOLD}${role}${NC}   | WAN: ${wan:-none} | fwd4: ${fwd}"
  echo -e " WG IP      : ${BOLD}${wg_ip}${NC}"
  echo -e " Public IP  : ${ip4:-unknown}${ip6:+ / ${ip6}} | FW: ${fw}"
  echo -e " Service    : ${active} | Boot: ${enabled} | Restart: ${rst}"
  echo -e " Public Key : ${pub}"
  echo -e "${CYAN}------------------------------------------------------${NC}"
  echo -e "  1. Install / Setup as Server (Mother Node)"
  echo -e "  2. Install / Setup as Client (Child Node)"
  echo -e "  3. Add Peer (Server only, hot-reload)"
  echo -e "  4. Remove Peer (Server only, hot-reload)"
  echo -e "  5. Start / Restart ${WG_IF}"
  echo -e "  6. Stop ${WG_IF}"
  echo -e "  7. Show Status (wg show)"
  echo -e "  8. Toggle Auto-start on Boot"
  echo -e "  9. Toggle Restart on Failure (systemd)"
  echo -e " 10. Delete / Uninstall WireGuard (${WG_IF})"
  echo -e " 11. Test Connection (handshake, ping, MTU)"
  echo -e " 12. List Peers"
  echo -e "  0. Exit"
  echo -e "${CYAN}======================================================${NC}"
}

main() {
  require_root
  while true; do
    draw_menu
    read -rp "Select an option [0-12]: " choice
    case "${choice}" in
      1) action_install_server ;;
      2) action_install_client ;;
      3) action_add_peer ;;
      4) action_remove_peer ;;
      5) systemctl restart "wg-quick@${WG_IF}" && echo -e "${GREEN}Restarted.${NC}"; pause ;;
      6) systemctl stop "wg-quick@${WG_IF}" && echo -e "${YELLOW}Stopped.${NC}"; pause ;;
      7) wg show || true; echo; systemctl status "wg-quick@${WG_IF}" --no-pager -l || true; pause ;;
      8) action_toggle_autostart ;;
      9) action_toggle_restart_on_fail ;;
      10) action_delete_all ;;
      11) action_test_connection ;;
      12) action_list_peers ;;
      0) exit 0 ;;
      *) echo -e "${RED}Invalid option.${NC}"; sleep 1 ;;
    esac
  done
}

main "$@"
