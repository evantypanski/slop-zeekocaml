# @TEST-EXEC: zeek -NN Demo::Ocaml |sed -e 's/version.*)/version)/g' >output
# @TEST-EXEC: btest-diff output
