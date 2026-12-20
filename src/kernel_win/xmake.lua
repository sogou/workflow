target("kernel")
    if is_plat("windows") then
        set_kind("object")
        add_files("*.cc")
        add_files("*.c")
        add_includedirs("win_include")
        add_defines("_WIN32_WINNT=0x0601")
    else
        set_kind("phony")
    end
