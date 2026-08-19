(* dns_request(c: connection, msg: dns_msg, query: string,
                qtype: count, qclass: count, original_query: string) *)

open Zeekml

let on_dns_request = function
  | [ Record conn; _msg; String query; Count qtype; _qclass; _orig ] ->
    let src = match field "id" conn with
      | Some (Record id) ->
        (match field "orig_h" id with Some (Addr a) -> a | _ -> "?")
      | _ -> "?"
    in
    Printf.printf "dns_request: %s asked for %S (qtype %Lu)\n" src query qtype;
    flush stdout
  | args ->
    Printf.printf "dns_request (unmatched): [%s]\n"
      (String.concat "; " (List.map to_string args));
    flush stdout

let () = register "dns_request" on_dns_request
