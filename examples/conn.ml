(* A loadable zeekocaml handler unit.

   Build:
     ocamlopt -shared -I <build-dir> -o conn.cmxs examples/conn.ml
   (<build-dir> holds zeekml.cmi, emitted when the plugin is built.)

   Run:
     ZEEKOCAML_SCRIPTS=$(pwd)/conn.cmxs \
     ZEEK_PLUGIN_PATH=$(pwd)/build ZEEK_PLUGIN_ACTIVATE=Demo::Ocaml \
         zeek -b -r trace.pcap

   Loading it runs this top-level, which registers the handler -- nothing is
   baked into the plugin. This is the OCaml equivalent of a .zeek script. *)

open Zeekml

let addr = function Some (Addr a) -> a | _ -> "?"
let port = function Some (Port (n, _)) -> Int64.to_string n | _ -> "?"

(* connection_established(c: connection). c.id is a conn_id record holding
   the endpoints. *)
let on_connection_established = function
  | [ Record conn ] ->
    (match field "id" conn with
     | Some (Record id) ->
       Printf.printf "connection established: %s:%s -> %s:%s\n"
         (addr (field "orig_h" id)) (port (field "orig_p" id))
         (addr (field "resp_h" id)) (port (field "resp_p" id));
       flush stdout
     | _ -> ())
  | _ -> ()

let () = register "connection_established" on_connection_established
