from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, arp
from collections import defaultdict
import time

class SmartSDNController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SmartSDNController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.virtual_ip = "10.0.0.100"
        self.virtual_mac = "00:00:00:00:00:64"
        self.servers = [
            {"ip": "10.0.0.101", "mac": "00:00:00:00:01:01", "port": None},
            {"ip": "10.0.0.102", "mac": "00:00:00:00:01:02", "port": None},
            {"ip": "10.0.0.103", "mac": "00:00:00:00:01:03", "port": None}
        ]
        self.server_index = 0
        self.active_connections = {}
        self.packet_count = defaultdict(int)
        self.last_check_time = time.time()
        self.blocked_hosts = set()
        self.PACKET_THRESHOLD = 20
        self.CHECK_INTERVAL = 1

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        self.logger.info("Switch connected: %s", datapath.id)

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst,
                                idle_timeout=idle_timeout,
                                hard_timeout=hard_timeout)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        # === DoS CHECK FIRST, before anything else ===
        if ip_pkt:
            src_ip = ip_pkt.src
            if self.is_dos_attack(src_ip):
                self.logger.warning("DoS DETECTED from %s - BLOCKING", src_ip)
                self.block_host(datapath, src_ip, eth.src)
                return

        if eth.ethertype == 0x0806:
            self.handle_arp(msg, pkt, eth, in_port)
            return

        if not ip_pkt:
            self.handle_normal_forwarding(msg, eth, in_port)
            return

        dst_ip = ip_pkt.dst
        if dst_ip == self.virtual_ip:
            self.handle_load_balancing(msg, pkt, eth, ip_pkt, in_port)
            return

        self.handle_normal_forwarding(msg, eth, in_port)
  
    def is_dos_attack(self, src_ip):
        if src_ip in self.blocked_hosts:
          return True
        current_time = time.time()
        self.packet_count[src_ip] += 1
        if current_time - self.last_check_time > self.CHECK_INTERVAL:
            for ip, count in list(self.packet_count.items()):
                packets_per_sec = count / self.CHECK_INTERVAL
                if packets_per_sec > self.PACKET_THRESHOLD:
                    self.blocked_hosts.add(ip)
                    self.logger.warning("Host %s sending %.0f pkt/s - BLOCKED", ip, packets_per_sec)
            self.packet_count.clear()
            self.last_check_time = current_time
        return src_ip in self.blocked_hosts

    def block_host(self, datapath, src_ip, src_mac):
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
        actions = []
        self.add_flow(datapath, 100, match, actions, hard_timeout=60)
        self.logger.info("DROP rule installed for %s", src_ip)

    def handle_load_balancing(self, msg, pkt, eth, ip_pkt, in_port):
        datapath = msg.datapath
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        if not tcp_pkt:
            return
        src_ip = ip_pkt.src
        if src_ip in self.active_connections:
            server = self.active_connections[src_ip]
        else:
            server = self.servers[self.server_index]
            self.server_index = (self.server_index + 1) % len(self.servers)
            self.active_connections[src_ip] = server
            self.logger.info("Load Balancer: %s -> %s", src_ip, server['ip'])

        if server["port"] is None:
            for mac, port in self.mac_to_port.get(datapath.id, {}).items():
                if mac == server["mac"]:
                    server["port"] = port
                    break

        if server["port"] is None:
            actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
        else:
            actions = [
                parser.OFPActionSetField(eth_dst=server["mac"]),
                parser.OFPActionSetField(ipv4_dst=server["ip"]),
                parser.OFPActionOutput(server["port"])
            ]

        match = parser.OFPMatch(
            in_port=in_port, eth_type=0x0800,
            ipv4_src=src_ip, ipv4_dst=self.virtual_ip,
            ip_proto=6, tcp_dst=tcp_pkt.dst_port
        )
        self.add_flow(datapath, 10, match, actions, idle_timeout=30)

        reverse_match = parser.OFPMatch(
            eth_type=0x0800, ipv4_src=server["ip"], ipv4_dst=src_ip
        )
        reverse_actions = [
            parser.OFPActionSetField(eth_src=self.virtual_mac),
            parser.OFPActionSetField(ipv4_src=self.virtual_ip),
            parser.OFPActionOutput(in_port)
        ]
        self.add_flow(datapath, 10, reverse_match, reverse_actions, idle_timeout=30)

        out = parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id,
            in_port=in_port, actions=actions, data=msg.data
        )
        datapath.send_msg(out)

    def handle_arp(self, msg, pkt, eth, in_port):
        arp_pkt = pkt.get_protocol(arp.arp)
        if not arp_pkt:
            return
        if arp_pkt.opcode == arp.ARP_REQUEST and arp_pkt.dst_ip == self.virtual_ip:
            self.send_arp_reply(msg.datapath, eth.src, arp_pkt.src_ip,
                                self.virtual_mac, self.virtual_ip, in_port)
            return
        self.handle_normal_forwarding(msg,eth,in_port)

    def send_arp_reply(self, datapath, dst_mac, dst_ip, src_mac, src_ip, out_port):
        parser = datapath.ofproto_parser
        e = ethernet.ethernet(dst=dst_mac, src=src_mac, ethertype=0x0806)
        a = arp.arp(opcode=arp.ARP_REPLY, src_mac=src_mac, src_ip=src_ip,
                    dst_mac=dst_mac, dst_ip=dst_ip)
        p = packet.Packet()
        p.add_protocol(e)
        p.add_protocol(a)
        p.serialize()
        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=0xffffffff,
                                  in_port=datapath.ofproto.OFPP_CONTROLLER,
                                  actions=actions, data=p.data)
        datapath.send_msg(out)

    def handle_normal_forwarding(self, msg, eth, in_port):
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port
        if eth.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth.dst]
        else:
            out_port = ofproto.OFPP_FLOOD
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=eth.dst)
            self.add_flow(datapath, 1, match, actions)
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)