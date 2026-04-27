#!/usr/bin/python
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel

class LoadBalancerTopology(Topo):
    def build(self):
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        client1 = self.addHost('client1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        client2 = self.addHost('client2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        attacker = self.addHost('attacker', ip='10.0.0.10/24', mac='00:00:00:00:00:0a')
        server1 = self.addHost('server1', ip='10.0.0.101/24', mac='00:00:00:00:01:01')
        server2 = self.addHost('server2', ip='10.0.0.102/24', mac='00:00:00:00:01:02')
        server3 = self.addHost('server3', ip='10.0.0.103/24', mac='00:00:00:00:01:03')
        self.addLink(client1, s1, cls=TCLink, delay='1ms')
        self.addLink(client2, s1, cls=TCLink, delay='1ms')
        self.addLink(attacker, s1, cls=TCLink, delay='1ms')
        self.addLink(server1, s1, cls=TCLink, delay='1ms')
        self.addLink(server2, s1, cls=TCLink, delay='1ms')
        self.addLink(server3, s1, cls=TCLink, delay='1ms')

def startNetwork():
    topo = LoadBalancerTopology()
    net = Mininet(
        topo=topo,
        controller=lambda name: RemoteController(name, ip='172.17.0.2', port=6653),
        switch=OVSSwitch,
        link=TCLink,
        autoSetMacs=False
    )
    net.start()
    print("*** Starting web servers ***")
    net.get('server1').cmd('python3 -m http.server 80 &')
    net.get('server2').cmd('python3 -m http.server 80 &')
    net.get('server3').cmd('python3 -m http.server 80 &')
    print("*** Network started ***")
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    startNetwork()