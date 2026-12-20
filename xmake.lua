set_project("workflow")
set_version("1.1.0")

option("workflow_inc",  {description = "workflow inc", default = "$(projectdir)/_include"})
option("workflow_lib",  {description = "workflow lib", default = "$(projectdir)/_lib"})
option("kafka",         {description = "build kafka component", default = false})
option("consul",        {description = "build consul component", default = true})
option("mysql",         {description = "build mysql component", default = true})
option("redis",         {description = "build redis component", default = true})
option("upstream",      {description = "build upstream component", default = true})
option("memcheck",      {description = "valgrind memcheck", default = false})

if is_mode("release") then
    set_optimize("faster")
    set_strip("all")
elseif is_mode("debug") then
    set_symbols("debug")
    set_optimize("none")
end

set_languages("gnu90", "c++11")
set_warnings("all")
set_exceptions("no-cxx")

add_requires("openssl")
add_packages("openssl")
if not is_plat("windows") then
    add_syslinks("pthread")
else
    add_syslinks("ws2_32", "mswsock", "bcrypt", "crypt32", "gdi32", "user32", "advapi32", "iphlpapi")
    add_defines("_WIN32_WINNT=0x0601")
end

if has_config("kafka") then
    add_requires("snappy", "lz4", "zstd", "zlib")
end

add_includedirs(get_config("workflow_inc"))
add_includedirs(path.join(get_config("workflow_inc"), "workflow"))

set_config("buildir", "build.xmake")

if is_plat("windows") then
    add_includedirs("src/kernel_win", "src/kernel_win/win_include")
    add_cxflags("-Wno-invalid-offsetof", {force = true})
    add_ldflags("-static-libgcc", "-static-libstdc++")
else
    add_cflags("-fPIC", "-pipe")
    add_cxxflags("-fPIC", "-pipe", "-Wno-invalid-offsetof")
end
if (is_plat("macosx")) then
    add_cxxflags("-Wno-deprecated-declarations")
end

includes("src", "test", "benchmark", "tutorial")

