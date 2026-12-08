import json 

weights={
    "leven_01":40,
    "leven_02":25,
    "absolute_path":35,
    "relative_path":20,
    "port_listening":15,
    "multi_report":15,
}

def count_weights(info):
    score =0
    reasons=[]
    for e in info["Levenshtein"]:
        if e["distance"]==1 :
            score += weights["leven_01"]
            reasons.append(f"similar name to a known process,distance of 1")

        else :
            score += weights["leven_02"]
            reasons.append(f"similar name to a known process,distance of 2")

    for e in info["CheckPath"]:
        if e["type"] == "relative" :
            score += weights["relative_path"]
            reasons.append("sudo execution in a relative path,Bash history needs to be checked")
        else:
            score += weights["absolute_path"]
            reasons.append("sudo execution in a non system path")
    if info["Levenshtein"] and info["CheckPath"]:
        score += weights["multi_report"]
        reasons.append("Detected by multiple checks")
    
    for element in info["vPort"]:
        if element["Source Addr"] in ('0.0.0.0',"::"):
            score += weights["port_listening"]
            reasons.append(f"Listening on{element['Proto']} port {element['Source Port']}")
            break
    return score,reasons


def load_data():
    with open("./out/pstree/findings.json","r") as f:
        lev_res = json.load(f)
    with open("./out/psaux/suspicious_path.json","r") as f:
        paths_res=json.load(f)
    with open("./out/ports/process_Info.json") as f:
        ports=json.load(f)
    return lev_res,paths_res,ports

#combine les infos receuillies classes par pid
def combine_results(lev_res,paths_res,ports):
    result ={} #stocke le pid et dans quelle verification il apparait
    def verif_dict(pid):
        if pid not in result :
            result[pid]={"Levenshtein":[],"CheckPath": [],"vPort": []}
    for elem in lev_res:
        verif_dict(elem["PID"])
        result[elem["PID"]]["Levenshtein"].append(elem)
    for elem in paths_res: 
        verif_dict(elem["PID"])
        result[elem["PID"]]["CheckPath"].append(elem)

    for pid,val in ports.items():
        if int(pid) in result :
            result[int(pid)]["vPort"]=val
    return result
#pr recup ppid 
def get_ppid(info): 
    if info["Levenshtein"]:
        return info["Levenshtein"][0]["PPID"]
    elif info["CheckPath"]:
        return info["CheckPath"][0]["PPID"]
    return None

#gestion de la redondance dun processus et son fils
def group_results(result):
    event={}
    for pid,info in result.items():
        if get_ppid(info) not in result : 
            event[pid]={"pids":[pid],**info}
    for pid,info in result.items():
        ppid= get_ppid(info)
        if ppid in result:
            event[ppid]["pids"].append(pid)
    return event

#elle prend en entrée les events
def create_report(events):
    lines=[]
    for key,info in events.items():
        score,reasons=count_weights(info)
        lines.append({
            "pids":info["pids"],
            "process": get_process(info),
            "score": score,
            "reasons": reasons,

        })
    return lines

def get_process(info):
    if info["Levenshtein"]:
        return info["Levenshtein"][0]["COMM"]
    if info["CheckPath"]:
        return info["CheckPath"][0]["ARGS"]
    return None

def report():
    lines = create_report(group_results(combine_results(*load_data())))
    with open("out/report.json","w",encoding="utf-8") as f:
        json.dump(lines,f,indent=4,ensure_ascii=False)

if __name__ == "__main__":
    report()