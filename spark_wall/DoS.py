from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import packet, ipv4
from ryu.ofproto import ofproto_v1_3
import time

class IDSWithBlocking(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def _init_(self, *args, **kwargs):
        super(IDSWithBlocking, self).init(*args, **kwargs)
        self.stats = {}          # {src_ip: [packet_count, start_time]}
        self.blocked_ips = set() # قائمة الـ IPs المحظورة
        self.threshold = 100     # حد الهجوم (100 حزمة في الثانية)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        pkt = packet.Packet(msg.data)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if ip_pkt:
            src_ip = ip_pkt.src
            
            # 1. التحقق إذا كان الـ IP محظوراً مسبقاً (لتجنب تكرار المعالجة)
            if src_ip in self.blocked_ips:
                return

            # 2. تحليل حركة المرور
            curr_time = time.time()
            if src_ip not in self.stats:
                self.stats[src_ip] = [1, curr_time]
            else:
                self.stats[src_ip][0] += 1
                elapsed = curr_time - self.stats[src_ip][1]

                # 3. إذا مرّت ثانية واحدة، نقيم الحالة
                if elapsed >= 1.0:
                    rate = self.stats[src_ip][0]
                    if rate > self.threshold:
                        self.block_attacker(datapath, src_ip, rate)
                    
                    # إعادة ضبط العداد
                    self.stats[src_ip] = [0, time.time()]

    def block_attacker(self, datapath, ip, rate):
        """إضافة قانون للمفتاح لإسقاط حزم المهاجم"""
        self.blocked_ips.add(ip)
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # تعريف معيار المطابقة (المصدر = IP المهاجم)
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
        
        # تعريف الإجراء (فارغ يعني Drop/إسقاط)
        instructions = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]

        # إرسال الأمر للمفتاح بأولوية عالية (Priority=100)
        mod = parser.OFPFlowMod(
            datapath=datapath, 
            priority=100,
            match=match, 
            instructions=instructions,
            idle_timeout=60 # فك الحظر تلقائياً بعد 60 ثانية من التوقف
        )
        datapath.send_msg(mod)
        
        print(f"!!! ATTACK DETECTED !!! IP: {ip} | Rate: {rate} p/s")
        print(f">>> ACTION: IP {ip} has been BLOCKED for 60 seconds.")
