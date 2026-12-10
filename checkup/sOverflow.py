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
    
def writeFormat(rem2key:int):
    nRem = []
    pid = rem2key
    args = rem2[rem2key]['ARGS']
    com = rem2[rem2key]['COMM']
    children = rem2[rem2key]['__children']
    argsSplit = args.split()
    
    if len(children) != 0:
        reason = "possible overflow on stack, starting other process"
    else :
        reason = "possible overflow on stack"
    cmpt = 0
    for arg in argsSplit:
        if len(arg) > 50: #A CHANGER
            cmpt += 1
            
    #ADD LIST OF SYSCALL OF PID IF CHILDREN > 0
    if cmpt > 0:
        reason += f", suspicious argument number : {cmpt}"

    nRem.append({"PID" : pid, "ARGS" : args, "COMM" : com, "children" : children, "reason" : reason})    
    with open(f"out/bo/finding.json","w") as f:
        json.dump(nRem,f,ensure_ascii=False,indent=2)
    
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
    if getFromMalfind():
        #print(rem)
        for c in rem.keys():
            getPsAux(c)
            writeFormat(c)
    #print(rem2)
    #writeAll()