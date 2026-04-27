#!/usr/bin/env python3
import subprocess
import time
import sys

def generate_traffic(virtual_ip, num_requests=10):
    print("Generating legitimate traffic to {}".format(virtual_ip))
    for i in range(num_requests):
        result = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", 
             "http://{}".format(virtual_ip)],
            capture_output=True, text=True
        )
        print("Request {}: HTTP {}".format(i+1, result.stdout.strip()))
        time.sleep(0.5)
    print("Done: {} requests sent".format(num_requests))

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "10.0.0.100"
    requests = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    generate_traffic(target, requests)