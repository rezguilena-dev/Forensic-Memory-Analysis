#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True

import json

rem = {}

def getPort(PID:int):
  #Verifie si un port à été ouvert par le processsus donné (PID)
  with open('ressources/out/linux.sockstat.json') as jsF :
    jsD = json.load(jsF)
    i = 0
    while  i < len(jsD) and jsD[i]['PID'] != PID:
      i += 1
    if jsD[i]['PID'] == PID:
      return True
  return False

'''la fonction parcours le sockstat 
1- stocke les processus deja visités dans seen pour eviter les doublons
2- ajoute les infos necessaires dans une liste 
3- stocke ces infos dans rem
'''
def getPortL(PIDs: list):
    for PID in PIDs:
        l = []
        with open('ressources/out/linux.sockstat.json') as jsF:
            jsD = json.load(jsF)
        seen = set()
        for proc in jsD:
            if proc["PID"] == PID:
                
              k = ( proc["Proto"],
                    proc["Source Addr"],
                    proc["Source Port"],
                    proc["Destination Addr"],
                    proc["Destination Port"],
                    proc["Type"])
                if k not in seen:
                    seen.add(k)
                    l.append({
                        "PID": proc["PID"],
                        "Process Name":proc["Process Name"],
                        "Proto": proc["Proto"],
                        "Source Addr": proc["Source Addr"],
                        "Source Port": proc["Source Port"],
                        "Destination Addr": proc["Destination Addr"],
                        "Destination Port":proc["Destination Port"],
                        "State": proc["State"],
                        "Type": proc["Type"] })
        rem[PID] = l
        
def writeFile(PID:int):
  #Ecrit le contenu de rem[PID] dans un fichier process{numProcess}.json
  try:
     f = open(f"out/ports/process{PID}.json", "x")
  except:
    #overwriting
    with open(f"out/ports/process{PID}.json", "w") as f:
      json.dump(rem[PID],f,ensure_ascii=False, indent=2)
  else :
    #adding
    with open(f"out/ports/process{PID}.json", "a") as f:
      json.dump(rem[PID],f,ensure_ascii=False, indent=2)
      
def writeAll():
  for r in rem :
    writeFile(r)


def getPortFromJSON(filepath:str)->int:
  try:
    with open(filepath,"r") as f:
      fD = json.load(f)
      while fD[0]["__children"] != []:
        fD = fD[0]["__children"]
      return fD[0]["PID"]
  except:
    print("Error, filepath incorrect")

#recupere les pid suspects issus de levenshtein
def get_PID():
  with open("./out/pstree/findings.json","r") as f:
        findings = json.load(f)
  pids=[]
  for proc in findings :
    pids.append(proc["PID"])
  return pids

def verif_port():
  #getPortL([4909])
  with open("./out/psaux/suspicious_path.json","r") as f:
        path_findings = json.load(f)
  pids = get_PID()
  for proc in path_findings:
    pids.append(proc["PID"])
  pids= list(set(pids))
  getPortL(pids)
  writeAll()
if __name__ == "__main__":
  verif_port()
  
  
