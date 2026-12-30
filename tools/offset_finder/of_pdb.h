#ifndef OF_PDB_H
#define OF_PDB_H

#include "of_rules.h"

typedef struct {
    int loaded;                /* DbgHelp loaded module & PDB */
    int verified;              /* SymType==SymPdb && PdbSig70==PE RSDS GUID && PdbAge==PE RSDS Age && PdbUnmatched==0 */
    int sym_type;
    unsigned long pdb_age;
    int pdb_unmatched;
    char pdb_sig70_compact[33];
    char pdb_name_base[128];   /* PDB file basename only (never emit full local paths into reports) */
    size_t total_symbols;
} OF_PDB_STATUS;

/* Runs local-only PDB checks. Never contacts symbol servers (pdb_dir must be a plain local directory). */
int of_run_pdb_checks(OF_RESULTS *res, const char *pe_path, const char *pdb_dir,
                      OF_PDB_STATUS *st, char *err, size_t errcap);

#endif
