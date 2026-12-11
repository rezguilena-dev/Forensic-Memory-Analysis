from .levenshtein import executeLevenstein as execute_levenshtein
from .checkPath import executePath
from .sOverflow import superFunction
from .vPort import verif_port
from .correlation import report

DETECTORS= {
  "levenshtein":execute_levenshtein,
  "path": executePath,
  "buffer_overflow":superFunction,
}