# @TEST-DOC: A custom Zeek event is marshalled into OCaml, exercising value-model
# edge cases: max count (2^64-1), an int a double can't hold (2^53+1), a negative
# int, -0.0, a byte string with a quote/tab/embedded NUL, the empty string, bool.
#
# @TEST-EXEC: zeek -b edge.zeek edge.ml >output
# @TEST-EXEC: btest-diff output

@TEST-START-FILE edge.zeek
global zeekocaml_edge: event(zero: count, big: count, i: int, ni: int,
                             d: double, nd: double, s: string, empty: string,
                             b: bool);

event zeek_init()
	{
	event zeekocaml_edge(0, 18446744073709551615, 9007199254740993, -42,
	                     3.141592653, -0.0, "q\"t\tb\x00end", "", F);
	}
@TEST-END-FILE

@TEST-START-FILE edge.ml
open Zeekml

(* Print the marshalled args verbatim so the baseline pins the exact
   representation of each edge case. *)
let () =
  register "zeekocaml_edge" (fun args ->
    Printf.printf "%s\n" (String.concat "; " (List.map to_string args));
    flush stdout)
@TEST-END-FILE
