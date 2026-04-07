from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, icmp, tcp, udp, arp, dhcp
import time

class UltimateIDS(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(UltimateIDS, self).__init__(*args, **kwargs)
        # جداول البيانات للمراقبة
        self.stats = {}        # {ip: {'count': 0, 'start': 0}}
        self.mac_track = {}    # {port: set(macs)}
        self.port_scan = {}    # {ip: set(ports)}
        self.dhcp_track = {}   # {port: count}
        self.blocked_ips = set()

        # إعدادات الحدود (Thresholds)
        self.ICMP_LIMIT = 50    # حزم/ثانية
        self.MAC_LIMIT = 30     # MACs مختلفة لكل منفذ
        self.SCAN_LIMIT = 15    # منافذ مختلفة/ثانية
        self.UDP_LIMIT = 100    # حزم UDP/sec

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        ip = pkt.get_protocol(ipv4.ipv4)
        arp_pkt = pkt.get_protocol(arp.arp)

        # 1️⃣ اكتشاف MAC Flooding
        self._check_mac_flood(datapath, port, eth.src)

        if ip:
            src_ip = ip.src
            if src_ip in self.blocked_ips:
                return

            # 2️⃣ اكتشاف ICMP Flood
            if pkt.get_protocol(icmp.icmp):
                self._analyze_traffic(datapath, src_ip, "ICMP Flood", self.ICMP_LIMIT)

            # 3️⃣ اكتشاف Port Scanning (TCP/UDP)
            t = pkt.get_protocol(tcp.tcp) or pkt.get_protocol(udp.udp)
            if t:
                self._check_port_scan(datapath, src_ip, t.dst_port)

            # 4️⃣ اكتشاف UDP Flood
            if pkt.get_protocol(udp.udp):
                self._analyze_traffic(datapath, src_ip, "UDP Flood", self.UDP_LIMIT)

            # 5️⃣ اكتشاف DHCP Starvation
            if pkt.get_protocol(dhcp.dhcp):
                self._check_dhcp_starvation(datapath, port)

    # تحليل عدد الحزم لكل IP خلال ثانية واحدة
    def _analyze_traffic(self, dp, ip, attack_type, limit):
        curr = time.time()
        data = self.stats.setdefault(ip, {'count': 0, 'start': curr})
        data['count'] += 1
        if curr - data['start'] > 1.0:
            if data['count'] > limit:
                self.take_action(dp, ip, attack_type, "HIGH")
            data['count'] = 0
            data['start'] = curr

    # MAC Flood
    def _check_mac_flood(self, dp, port, mac):
        macs = self.mac_track.setdefault(port, set())
        macs.add(mac)
        if len(macs) > self.MAC_LIMIT:
            self.take_action(dp, f"Port:{port}", "MAC Flooding", "CRITICAL")
            macs.clear()

    # Port Scanning
    def _check_port_scan(self, dp, ip, d_port):
        ports = self.port_scan.setdefault(ip, set())
        ports.add(d_port)
        if len(ports) > self.SCAN_LIMIT:
            self.take_action(dp, ip, "Port Scanning", "MEDIUM")
            ports.clear()

    # DHCP Starvation
    def _check_dhcp_starvation(self, dp, port):
        self.dhcp_track[port] = self.dhcp_track.get(port, 0) + 1
        if self.dhcp_track[port] > 20:
            self.take_action(dp, f"Port:{port}", "DHCP Starvation", "HIGH")

    # اتخاذ إجراء حظر
    def take_action(self, dp, target, attack, severity):
        print(f"[{severity}] !!! {attack} DETECTED !!! Target: {target}")
        if "Port" in target:
            # حظر منفذ
            self._send_block_flow(dp, in_port=int(target.split(':')[1]))
        else:
            # حظر IP
            self.blocked_ips.add(target)
            self._send_block_flow(dp, src_ip=target)

    # إرسال Flow Rule للحظر
    def _send_block_flow(self, dp, src_ip=None, in_port=None):
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        if src_ip:
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
        else:
            match = parser.OFPMatch(in_port=in_port)

        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
        mod = parser.OFPFlowMod(
            datapath=dp,
            priority=1000,
            idle_timeout=120,
            match=match,
            instructions=inst
        )
        dp.send_msg(mod)
        print(f">>> System: Traffic from {src_ip or 'Port '+str(in_port)} is BLOCKED for 2 minutes.")
