(* zeekocaml: the native OCaml side.

   Zeek events are marshalled generically. Each argument Val is converted
   into a [zeek_val] -- an ordinary OCaml value, no Zeek [Val] cell crosses
   the boundary -- and delivered to a handler looked up by event name.

   To handle a new event, [register] a function for its name; the C++ side
   asks [wants]/[wanted_events] which names to subscribe to, then calls
   [dispatch] with the marshalled argument list. *)

(* Native mirror of the Zeek types the marshaller currently supports.
   The C++ side depends on this constructor order (see OcamlBridge.cc). *)
type zeek_val =
  | Bool of bool
  | Count of int64          (* uint64, bit-exact *)
  | Int of int64
  | Double of float
  | Time of float
  | Interval of float
  | String of string        (* raw bytes, not UTF-8 *)
  | Addr of string
  | Subnet of string
  | Port of int64 * string  (* number, protocol *)
  | Enum of string
  | Record of (string * zeek_val option) list  (* field name, value (None = unset &optional) *)
  | Vector of zeek_val list
  | Set of zeek_val list
  | Table of (zeek_val * zeek_val) list
  | Unsupported of string   (* Zeek type name we don't marshal yet *)

let rec to_string = function
  | Bool b -> Printf.sprintf "bool(%b)" b
  | Count c -> Printf.sprintf "count(%Lu)" c
  | Int i -> Printf.sprintf "int(%Ld)" i
  | Double d -> Printf.sprintf "double(%.9g)" d
  | Time t -> Printf.sprintf "time(%.6f)" t
  | Interval i -> Printf.sprintf "interval(%gs)" i
  | String s -> Printf.sprintf "string(%S)" s
  | Addr a -> Printf.sprintf "addr(%s)" a
  | Subnet s -> Printf.sprintf "subnet(%s)" s
  | Port (n, p) -> Printf.sprintf "port(%Lu/%s)" n p
  | Enum e -> Printf.sprintf "enum(%s)" e
  | Record fields ->
    let field (name, v) = match v with
      | Some x -> Printf.sprintf "%s=%s" name (to_string x)
      | None -> Printf.sprintf "%s=<unset>" name
    in
    Printf.sprintf "record{%s}" (String.concat "; " (List.map field fields))
  | Vector xs ->
    Printf.sprintf "vector[%s]" (String.concat "; " (List.map to_string xs))
  | Set xs ->
    Printf.sprintf "set{%s}" (String.concat ", " (List.map to_string xs))
  | Table kvs ->
    let entry (k, v) = Printf.sprintf "%s -> %s" (to_string k) (to_string v) in
    Printf.sprintf "table{%s}" (String.concat ", " (List.map entry kvs))
  | Unsupported t -> Printf.sprintf "<unsupported:%s>" t

(* Event name -> handler. OCaml owns the subscription set. *)
let handlers : (string, zeek_val list -> unit) Hashtbl.t = Hashtbl.create 16

let register name f = Hashtbl.replace handlers name f

(* Queried by C++ before marshalling, so events with no handler are cheap. *)
let wants name = Hashtbl.mem handlers name

(* Queried once at startup so the plugin can RequestEvent each name. *)
let wanted_events () = Hashtbl.fold (fun name _ acc -> name :: acc) handlers []

let dispatch name args =
  match Hashtbl.find_opt handlers name with
  | Some f -> f args
  | None -> ()  (* C++ checks wants first, so normally unreachable *)

let () =
  Callback.register "zeekocaml_wants" wants;
  Callback.register "zeekocaml_wanted_events" wanted_events;
  Callback.register "zeekocaml_dispatch" dispatch

(* Look up a field by name in a marshalled record. Handy for handlers. *)
let field name fields = Option.join (List.assoc_opt name fields)

(* --- Loading external handler units --------------------------------------- *)

(* Native OCaml plugins are .cmxs shared objects. Loading one runs its module
   top-level, where it calls [register] -- so handlers arrive the same way the
   built-in ones would, but from a file passed at runtime rather than baked in.
   This is the OCaml analogue of handing Zeek a .zeek script. *)

let abs p = if Filename.is_relative p then Filename.concat (Sys.getcwd ()) p else p

(* Compile a .ml handler into a .cmxs on the fly, so a source file can be
   loaded directly -- the compile is hidden, the way Zeek hides its own.
   ZEEKOCAML_INCLUDE (colon-separated) locates zeekml.cmi; ZEEKOCAML_OCAMLOPT
   overrides the compiler. Returns the .cmxs path. Raises Failure on error. *)
let compile_ml src =
  let src = abs src in
  let base = Filename.remove_extension (Filename.basename src) in
  let dir = Filename.temp_dir "zeekocaml" "" in
  let out = Filename.concat dir (base ^ ".cmxs") in
  let incs =
    match Sys.getenv_opt "ZEEKOCAML_INCLUDE" with
    | Some s ->
      String.split_on_char ':' s
      |> List.filter (fun d -> d <> "")
      |> List.map (fun d -> "-I " ^ Filename.quote (abs d))
      |> String.concat " "
    | None -> ""
  in
  let ocamlopt = Option.value ~default:"ocamlopt" (Sys.getenv_opt "ZEEKOCAML_OCAMLOPT") in
  (* Compile inside the temp dir so intermediate .cm{i,x}/.o land there too. *)
  let cmd =
    Printf.sprintf "cd %s && %s -shared %s -o %s %s"
      (Filename.quote dir) ocamlopt incs (Filename.quote out) (Filename.quote src)
  in
  if Sys.command cmd <> 0 then
    failwith (Printf.sprintf "ocamlopt failed to compile %s" src);
  out

let load_file path =
  try
    let cmxs = if Filename.check_suffix path ".ml" then compile_ml path else path in
    Dynlink.loadfile cmxs
  with
  | Dynlink.Error e ->
    Printf.eprintf "[zeekocaml] cannot load %s: %s\n%!" path (Dynlink.error_message e)
  | Failure msg -> Printf.eprintf "[zeekocaml] %s\n%!" msg

let () = Callback.register "zeekocaml_load" load_file
