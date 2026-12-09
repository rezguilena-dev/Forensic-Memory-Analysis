from .levenshtein import executeLevenstein as execute_levenshtein
from .checkPath import executePath
from .vPort import verif_port
from .correlation import report

DETECTORS= {
  "levenshtein":execute_levenshtein,
  "path": executePath,
  
}