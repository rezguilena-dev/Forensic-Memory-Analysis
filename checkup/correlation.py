#!/usr/bin/python3
import sys
sys.dont_write_bytecode = True

import json 
from .config import load_json,WEIGHTS,THRESHOLDS,COLORS,RESET

def count_WEIGHTS(info):
    #Attribue des poids aux traces récupérées par les detecteurs
    score = 0
    reasons = []
    for e in info["Levenshtein"]:
        if e["distance"] == 1 :
            score += WEIGHTS["leven_01"]
            reasons.append(f"similar name to a known process,distance of 1")

        else :
            score += WEIGHTS["leven_02"]
            reasons.append(f"similar name to a known process,distance of 2")

    for e in info["CheckPath"]:
        if e["type"] == "relative" :
            score += WEIGHTS["relative_path"]
            reasons.append("sudo execution in a relative path,Bash history needs to be checked")
        else:
            score += WEIGHTS["absolute_path"]
            reasons.append("sudo execution in a non system path")
    
    for e in info["BufferOverflow"]:
        score += WEIGHTS["stack_exec"]
        with open(f"out/bo/finding.json","r") as jsF:
            jsD = json.load(jsF)
            reasons.append(jsD[0]['reason'])
    
    detectors = [info["Levenshtein"], info["CheckPath"], info["BufferOverflow"]]
    cmp =0
    for detect in detectors : 
        if detect : 
            cmp += 1
    if cmp >= 2 : 
        score += WEIGHTS["multi_report"]
        reasons.append("Detected by multiple checks")
       
    
    for element in info["vPort"]:
        if element["Source Addr"] in ('0.0.0.0',"::"):
            score += WEIGHTS["port_listening"]
            reasons.append(f"Listening on {element['Proto']} port {element['Source Port']}")
            break
    return score, reasons

def load_data():
    #Récupère les données trier dans les fichiers json de traitement
    lev_res = load_json("./out/pstree/findings.json")
    paths_res = load_json("./out/psaux/suspicious_path.json")
    ports = load_json("./out/ports/process_Info.json") or {}
    bo_res=load_json("./out/bo/finding.json")
    return lev_res,paths_res,bo_res,ports

def combine_results(lev_res,paths_res,bo_res,ports):
    #Combine les infos receuillies et les classe par pid
    result ={} #stocke le pid et dans quelle verification il apparait
    def verif_dict(pid):
        if pid not in result :
            result[pid]={"Levenshtein":[],"CheckPath": [],"BufferOverflow":[],"vPort": []}
    for elem in lev_res:
        verif_dict(elem["PID"])
        result[elem["PID"]]["Levenshtein"].append(elem)
    for elem in paths_res: 
        verif_dict(elem["PID"])
        result[elem["PID"]]["CheckPath"].append(elem)
    for elem in bo_res :
        verif_dict(elem["PID"])
        result[elem["PID"]]["BufferOverflow"].append(elem)
    for pid,val in ports.items():
        if int(pid) in result :
            result[int(pid)]["vPort"]=val
    return result

def get_ppid(info): 
    #Récupère le ppid d'un processus
    if info["Levenshtein"]:
        return info["Levenshtein"][0]["PPID"]
    elif info["CheckPath"]:
        return info["CheckPath"][0]["PPID"]
    elif info["BufferOverflow"]:
        return info["BufferOverflow"][0]["PPID"]
    return None

def group_results(result):
    #Gère la redondance d'un processus et son fils
    event = {}
    for pid,info in result.items():
        if get_ppid(info) not in result : 
            event[pid] = {"pids":[pid],**info}
    for pid,info in result.items():
        ppid = get_ppid(info)
        if ppid in result:
            event[ppid]["pids"].append(pid)
    return event

def create_report(events):
    #Génère le rapport, prend en entrée les events
    lines = []
    for key, info in events.items():
        score, reasons = count_WEIGHTS(info)
        lines.append({
            "pids" : info["pids"],
            "process" : get_process(info),
            "score" : score,
            "level" : get_level(score),
            "reasons" : reasons,

        })
    lines.sort(key=lambda x : x["score"], reverse=True)
    return lines


def get_level(score):
    #Attribue des niveaux de priorité aux traces
    for number, state in sorted(THRESHOLDS,reverse=True) : 
        if score >= number : 
            return state
    return "LOW"


def get_process(info):
    #Récupère le nom ou les arguments d'un processus
    if info["Levenshtein"]:
        return info["Levenshtein"][0]["COMM"]
    if info["CheckPath"]:
        return info["CheckPath"][0]["ARGS"]
    if info["BufferOverflow"]:
        return info["BufferOverflow"][0]["COMM"]
    return None

def display_report(lines):
    #Affiche le rapport dans le terminal
    for line in lines:
        color = COLORS[line["level"]] 
        end = RESET if color else ""
        pids = []
        for p in line["pids"]:
            pids.append(str(p))
        pids=",".join(pids)
        print("-" *40)
        print(f"{color}[{line['level']}] {line['score']} - PID {pids} - {line['process']}{end}")
        for reason in line["reasons"]:
            print(f"    - {reason}")

    print("-"*40)
    print(f"{len(lines)} suspicious events found")
    
def report():
    #Ecrit le rapport dans un fichier 'report.json'
    lines = create_report(group_results(combine_results(*load_data())))
    with open("out/report.json","w",encoding="utf-8") as f:
        json.dump(lines,f,indent=4,ensure_ascii=False)
    display_report(lines)
