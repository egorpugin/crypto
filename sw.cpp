void build(Solution &s) {
    auto cppstd = cpplatest;

    auto &crypto = s.addTarget<StaticLibrary>("crypto");
    {
        auto &t = crypto;
        t += cppstd;
        t += "src/.*\\.h"_rr;
        t.Public += "src/.*\\.natvis"_rr;

        //t.Public += "org.sw.demo.boost.asio"_dep;

        if (t.getCompilerType() == CompilerType::MSVC) {
            t.Public += "WIN32_LEAN_AND_MEAN"_def;
            t.Public.CompileOptions.push_back("/bigobj");
        }
        if (t.getCompilerType() == CompilerType::Clang || t.getCompilerType() == CompilerType::ClangCl) {
            t.Public.CompileOptions.push_back("-w");
        }
        if (t.getBuildSettings().TargetOS.Type == OSType::Windows || t.getBuildSettings().TargetOS.Type == OSType::Mingw) {
            t += "bcrypt.lib"_slib;
            t += "Crypt32.lib"_slib;
            t += "ws2_32.lib"_slib;
        }
        if (t.getBuildSettings().TargetOS.isApple()) {
            t += "CoreFoundation"_framework;
            t += "Security"_framework;
        }
    }

    auto &test = s.addTarget<Executable>("test");
    {
        auto &t = test;
        t += cppstd;
        t += "src/main.cpp";
        t += crypto;
        if (s.getExternalVariables()["ci-build"] == "true") {
            t += "CI_TESTS"_def;
        }
    }

    {
        auto &t = s.addTarget<Executable>("tlsparams");
        t.PackageDefinitions = true;
        t += cppstd;
        t += "tools/tlsparams.cpp";
        //t += "pub.egorpugin.primitives.http"_dep;
        t += "pub.egorpugin.primitives.sw.main"_dep;
        t += "org.sw.demo.zeux.pugixml"_dep;
        t += crypto;
    }

    auto &test2 = s.addTarget<Executable>("test2");
    {
        auto &t = test2;
        t += cppstd;
        t += "src/test.cpp";
    }

    auto &test3 = s.addTarget<Executable>("test3");
    {
        auto &t = test3;
        t += cppstd;
        t += "src/test3.cpp";
        t += "org.sw.demo.randombit.botan"_dep;
    }
}
