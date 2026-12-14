#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True

import json
import shlex
import os

systemPath = [
    "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    "/usr/lib/", "/usr/libexec/", "/lib/", "/snap/",
    "/usr/local/bin/", "/usr/local/sbin/"
]

arguments={"-u","-r","-E"}

def searchProgram(args):
    #Recherche les chemmins d'exécution
    """Formats à étudier : 
        sudo ./programme
        sudo /absolu
        sudo options programme 
    """
    index=0
    while index < len(args) and os.path.basename(args[index])== "sudo":
        index += 1
    while index < len(args) and args[index].startswith("-"):
        if args[index] in arguments : 
            index+=2 #argument et valeur
        else : 
            index+=1
    if index >= len(args):
        return None
    program=args[index]
    if program.startswith(("./","/","../")):
            return program
    return None

def isSystemPath(program):
    #Vérifie si program est un chemin système
    program = os.path.normpath(program)
    for path in systemPath :
        path = os.path.normpath(path) #je retire le / a la fin
        if program == path or program.startswith(path +"/") :
            return True
    return False

def analyzePsaux(data):
    #Analyse les chemins d'exécution suspects
    result = []
    seen = set() #programmes+PID  deja traités le meme programme peut etre lancé par different pid
    stats ={
        "total":len(data),
        "analyzed" : 0,
        "suspected" :0,
    }
    
    for proc in data:
        line = proc.get("ARGS", "")
        if not line:
            continue
        args = shlex.split(line)
        #skip les threads
        if not args or args[0].startswith("["):
            continue
        #commandes sans arguments
        if len(args) == 1 : 
            continue 
        program = searchProgram(args)
        if program is None : 
            continue
        pid = proc.get("PID")
        key = (pid,program)
        if key not in seen :
            seen.add(key)
            stats["analyzed"] += 1
            # Cas 1 : chemin absolu
            if os.path.isabs(program):
                if not isSystemPath(program):
                    result.append({
                        "PID": pid,
                        "PPID": proc.get("PPID"),
                        "ARGS": line,
                        "programme": program,
                        "type": "absolute_outside_system",
                        "reason": "Executable outside system paths"
                    })

            # Cas 2 : chemin relatif explicite
            else :
                result.append({
                    "PID": pid,
                    "PPID": proc.get("PPID"),
                    "ARGS": line,
                    "programme": program,
                    "type" :"relative",
                    "reason": "Relative path requiring verification in Bash history"
                })
    stats["suspected"] = len(result)                   
    return result, stats

def executePath():
    #Exécute les vérifications sur les chemins d'exécution
    with open("ressources/out/linux.psaux.json") as file:
        data = json.load(file)
    result, stats = analyzePsaux(data)
    with open("./out/psaux/suspicious_path.json", "w") as f:
        json.dump(result,f,indent=4)
