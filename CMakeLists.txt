cmake_minimum_required(VERSION 3.15 FATAL_ERROR)

project(ZeekPluginOcaml)

include(ZeekPlugin)

# --- Embedded OCaml runtime -------------------------------------------------
find_program(OCAMLOPT ocamlopt)
if (NOT OCAMLOPT)
    message(FATAL_ERROR "ocamlopt not found; install OCaml to build Demo::Ocaml")
endif ()

# caml/*.h live in the stdlib dir; the runtime needs OCaml's native C libs.
execute_process(COMMAND ${OCAMLOPT} -where
                OUTPUT_VARIABLE OCAML_STDLIB OUTPUT_STRIP_TRAILING_WHITESPACE)

set(OCAML_ML ${CMAKE_CURRENT_SOURCE_DIR}/src/ocaml/zeekml.ml)
set(OCAML_OBJ ${CMAKE_CURRENT_BINARY_DIR}/zeekml_ocaml.o)

# Compile the OCaml module and bundle the runtime into a single relocatable
# object we can drop straight onto the plugin's link line. dynlink.cmxa is
# linked in (with -linkall so it survives) so the resident runtime can load
# handler units (.cmxs) at run time. Compiling here also emits zeekml.cmi into
# the build dir, which external handler units compile against.
add_custom_command(
    OUTPUT ${OCAML_OBJ}
    COMMAND ${CMAKE_COMMAND} -E copy ${OCAML_ML} zeekml.ml
    COMMAND ${OCAMLOPT} -output-complete-obj -linkall -I +dynlink dynlink.cmxa
            -o ${OCAML_OBJ} zeekml.ml
    DEPENDS ${OCAML_ML}
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    COMMENT "Compiling OCaml runtime object (zeekml.ml)")
add_custom_target(zeekml_ocaml_obj DEPENDS ${OCAML_OBJ})

zeek_plugin_begin(Demo Ocaml ${ZEEK_PLUGIN_BEGIN_OPTS})
zeek_plugin_cc(src/Plugin.cc src/OcamlBridge.cc)
zeek_plugin_link_library(${OCAML_OBJ})
zeek_plugin_link_library(-lpthread)
zeek_plugin_dist_files(README.md CHANGES VERSION)
zeek_plugin_scripts(scripts/__load__.zeek scripts/__preload__.zeek scripts/types.zeek
                    scripts/Demo/Ocaml/__load__.zeek)
zeek_plugin_end()

# The plugin target exists after zeek_plugin_begin(); wire up the OCaml
# object build and the caml/ header include path.
zeek_get_plugin_target(_ocaml_target Demo Ocaml)
add_dependencies(${_ocaml_target} zeekml_ocaml_obj)
target_include_directories(${_ocaml_target} PRIVATE ${OCAML_STDLIB})

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" VERSION LIMIT_COUNT 1)

if ("${PROJECT_SOURCE_DIR}" STREQUAL "${CMAKE_SOURCE_DIR}")
    # Allows building rpm/deb packages via "make package" in build dir.
    include(ConfigurePackaging)
    ConfigurePackaging(${VERSION})
endif ()
