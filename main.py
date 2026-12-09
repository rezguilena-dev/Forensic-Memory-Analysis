#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True
import argparse 
import os
from checkup.config import PURPLE,RESET
from checkup import DETECTORS,verif_port,report
def main():
  x= argparse.ArgumentParser(description="Forensic Memory analysis launched ... ")
  x.add_argument("checks",nargs='*',choices=DETECTORS,help="Checks to run(default: all)")
  args = x.parse_args()
  checks= args.checks or list(DETECTORS)

  for i,check in enumerate(checks,start=1) : 
    print("***************************")
    print(f"verification number {i} : {check}\n")
    DETECTORS[check]()

  print(f"Port Verification launched ...")
  verif_port()
  print(f"{PURPLE}********** FINAL REPORT **********{RESET}")
  report()
  
if __name__ == "__main__":
  main()