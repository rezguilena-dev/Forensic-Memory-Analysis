#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True
import argparse 
import os
from checkup.config import PURPLE,RESET
from checkup import DETECTORS,verif_port,report

def main():
  #Lance les vérifications de chaque éléments de DETECTORS
  x= argparse.ArgumentParser(description="Forensic Memory analysis launched ... ")
  x.add_argument("checks",nargs='*',choices=DETECTORS,help="Checks to run(default: all)")
  args = x.parse_args()
  checks= args.checks or list(DETECTORS)
  for f in [  "out/pstree/findings.json",
              "out/psaux/suspicious_path.json",
              "out/ports/process_Info.json",
              "out/bo/finding.json"]:
              if os.path.exists(f):
                os.remove(f)
        
  for i,check in enumerate(checks,start=1) : 
    print("***************************")
    print(f"verification number {i} : {check}\n")
    DETECTORS[check]()


  print(f"{PURPLE}********** FINAL REPORT **********{RESET}")
  report()
  
if __name__ == "__main__":
  main()