#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True
from .config import load_json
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


def getPortL(PIDs: list):
  #Vérifie si un/plusieurs port ont été ouvert par la liste de processus
  '''Parcours le fichier sockstat 
    1- stocke les processus deja visités dans seen pour eviter les doublons
    2- ajoute les infos necessaires dans une liste 
    3- stocke ces infos dans rem
  '''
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
        

def writeAll():
  #Ecrit la sortie des traitements dans un fichier 'process_Info.json'
  with open(f"out/ports/process_Info.json","w") as f :
    json.dump(rem,f,ensure_ascii=False,indent=2)


def getPortFromJSON(filepath:str)->int:
  #Recupère les infos relatives aux ports dans le fichier filepath
  try:
    with open(filepath,"r") as f:
      fD = json.load(f)
      while fD[0]["__children"] != []:
        fD = fD[0]["__children"]
      return fD[0]["PID"]
  except:
    print("Error, filepath incorrect")


def get_PID():
  #Récupère les pid issus de levenshtein
  findings= load_json("./out/pstree/findings.json") 
  pids=[]
  for proc in findings :
    pids.append(proc["PID"])
  return pids

def verif_port():
  #Exécute les vérifications sur les ports
  path_findings = load_json("./out/psaux/suspicious_path.json")
  pids = get_PID()
  for proc in path_findings:
    pids.append(proc["PID"])
  pids= list(set(pids))
  getPortL(pids)
  writeAll()