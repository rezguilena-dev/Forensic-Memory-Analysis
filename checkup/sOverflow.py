#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True

import json
rem = {}
rem2 = {}

def getFromMalfind():
    #Vérifie si malfind a trouvé quelque chose en rapport avec le stack
    with open('ressources/out/2/linux_malfind.json') as jsF :
        jsD = json.load(jsF)
        i = 0
        while  i < len(jsD):
            if jsD[i]['Path'] == "[stack]":
                rem[jsD[i]['PID']] = jsD[i]
            i += 1
    if len(rem) == 0:
        return False
    return True

def writeAll():
  with open(f"out/bo/malfind_info.json","w") as f :
    json.dump(rem,f,ensure_ascii=False,indent=2)
  with open(f"out/bo/processus_argv_info.json", "w") as f2 :
    json.dump(rem2,f2,ensure_ascii=False,indent=2)
    
def getPsAux(PID:int):
    #Récupère les arguments du processus
    with open('ressources/out/2/linux_psaux.json') as jsF :
        jsD = json.load(jsF)
        i = 0
        while i < len(jsD):
            if jsD[i]['PID'] == PID:
                rem2[jsD[i]['PID']] = jsD[i]
            i += 1
            
if __name__ == "__main__":
    print(getFromMalfind())
    if getFromMalfind():
        #print(rem)
        for c in rem.keys():
            getPsAux(c)
    #print(rem2)
    writeAll()