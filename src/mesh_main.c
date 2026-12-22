/* Entry point for standalone mesh builds; src/client/main.c calls cmd_mesh when built into custhub */
#include "mesh.h"

int main(int argc, char **argv) { rel_set_args(argv); return cmd_mesh(argc, argv); }
