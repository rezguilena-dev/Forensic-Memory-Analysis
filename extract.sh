OUT_DIR="ressources/out"
if [ -d "$OUT_DIR" ]; then 
    python3 main.py 
    exit 0
fi 
if ! command -v vol; then 
    echo "+ Installing Volatility 3..."
    python3 -m pip install volatility3
fi
DUMP="$1"
SYMBOL="$2"


if [ -z "$DUMP" ] || [ -z "$SYMBOL" ]; then
    echo "Usage: ./extract.sh Memory_dump symbols_file"
    exit 1
fi 
mkdir -p "$OUT_DIR"


for p in linux.psaux linux.pstree linux.sockstat linux.malware.malfind linux.pscallstack linux.pagecache.Files
do
    echo "- $p"
    vol -s "$SYMBOL" -f "$DUMP" -r json "$p" > "$OUT_DIR/$p.json"

done
python3 main.py
