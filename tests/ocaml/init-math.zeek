# @TEST-DOC: An OCaml unit handles zeek_init and does plain arithmetic -- the
# minimal "OCaml runs inside Zeek" case, no events or marshalling involved.
#
# @TEST-EXEC: zeek -b math.ml >output
# @TEST-EXEC: btest-diff output

@TEST-START-FILE math.ml
open Zeekml

(* zeek_init carries no args; just compute and print. *)
let () =
  register "zeek_init" (fun _ ->
    let rec fact n = if n <= 1 then 1 else n * fact (n - 1) in
    let sum = List.fold_left ( + ) 0 [1; 2; 3; 4; 5; 6; 7; 8; 9; 10] in
    Printf.printf "sum(1..10)=%d fact(6)=%d\n" sum (fact 6);
    flush stdout)
@TEST-END-FILE
