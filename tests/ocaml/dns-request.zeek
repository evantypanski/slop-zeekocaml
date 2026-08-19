# @TEST-DOC: React to a real Zeek event. Not bare, so the DNS analyzer attaches
# and dns_request fires from the trace; the OCaml unit pulls the originator IP
# out of the (redef-extended) connection record and prints the query.
#
# @TEST-EXEC: zeek -r $TRACES/dns-caa.pcap dns.ml >output
# @TEST-EXEC: btest-diff output

@TEST-START-FILE dns.ml
open Zeekml

let addr = function Some (Addr a) -> a | _ -> "?"

(* dns_request(c, msg, query, qtype, qclass, original_query) -- the 6-arg
   prototype; c.id is a conn_id record holding the endpoints. *)
let () =
  register "dns_request" (function
    | [ Record conn; _msg; String query; Count qtype; _qclass; _orig ] ->
      let src =
        match field "id" conn with
        | Some (Record id) -> addr (field "orig_h" id)
        | _ -> "?"
      in
      Printf.printf "dns_request %s -> %S qtype=%Lu\n" src query qtype;
      flush stdout
    | _ -> ())
@TEST-END-FILE
