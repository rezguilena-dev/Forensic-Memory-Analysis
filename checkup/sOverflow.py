#!/usr/bin/python3
import sys
import os
sys.dont_write_bytecode = True

import json
remMalfind = {}
remPsaux = {}
remCallStack = {}
fRem = []

def getFromMalfind():
    #Vérifie si malfind a trouvé quelque chose en rapport avec le stack
    with open('ressources/out/2/linux_malfind.json') as jsF :
        jsD = json.load(jsF)
        i = 0
        while  i < len(jsD):
            if jsD[i]['Path'] == "[stack]":
                remMalfind[jsD[i]['PID']] = jsD[i]
            i += 1
    if len(remMalfind) == 0:
        return False
    return True

def getFromCallstack(PID:int):
    #Récupère tout les appels au stack fait par le programme suspect
    with open('ressources/out/2/linux_pscallstack.json') as jsF :
        jsD = json.load(jsF)
        i = 0
        while i < len(jsD):
            if jsD[i]['TID'] == PID:
                remCallStack[jsD[i]['Position']] = jsD[i]
            i += 1
                

def writeAll(keyMalfind):
    #Réécrit les trace trouvées dans des fichiers avec le PID du processus affilié 
    with open(f"out/bo/malfind_{keyMalfind}_info.json","w") as f :
        json.dump(remMalfind,f,ensure_ascii=False,indent=2)
    with open(f"out/bo/processus_argv_{keyMalfind}_info.json", "w") as f2 :
        json.dump(remPsaux,f2,ensure_ascii=False,indent=2)
    with open(f"out/bo/callstack_{keyMalfind}_info.json", "w") as f3 :
        json.dump(remCallStack,f3,ensure_ascii=False,indent=2)
    
def makeFormat(rem2key:int):
    #Formate les traces trouvées pour le résumé
    pid = rem2key
    args = remPsaux[rem2key]['ARGS']
    com = remPsaux[rem2key]['COMM']
    children = remPsaux[rem2key]['__children']
    argsSplit = args.split()
    
    if len(children) != 0:
        reason = "possible overflow on stack, starting other process"
    else :
        reason = "possible overflow on stack"
    cmpt = 0
    for arg in argsSplit:
        if len(arg) > 50: #A CHANGER
            cmpt += 1

    if cmpt > 0:
        reason += f", suspicious argument number : {cmpt}"

    fRem.append({"PID" : pid,"PPID" : remPsaux[rem2key]['PPID'], "ARGS" : args, "COMM" : com, "Callstack" : len(remCallStack.keys()), "children" : children, "reason" : reason})    

def writefindings():
    #Ecrit un résumé des traces trouvées dans un fichier 'finding.json'
    with open(f"out/bo/finding.json","w") as f:
        json.dump(fRem,f,ensure_ascii=False,indent=2)
    
def getPsAux(PID:int):
    #Récupère les arguments du processus
    with open('ressources/out/2/linux_psaux.json') as jsF :
        jsD = json.load(jsF)
        i = 0
        while i < len(jsD):
            if jsD[i]['PID'] == PID:
                remPsaux[jsD[i]['PID']] = jsD[i]
            i += 1
            
def superFunction():
    #Lance les vérifications pour le buffer overflow
    if getFromMalfind():
        for c in remMalfind.keys():
            getPsAux(c)
            getFromCallstack(c)
            writeAll(c)
            makeFormat(c)
    writefindings()
    