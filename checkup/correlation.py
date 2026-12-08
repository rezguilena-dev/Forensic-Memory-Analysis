import json 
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
if __name__ == "__main__":
    res = combine_results(*load_data())
    print(group_results(res))