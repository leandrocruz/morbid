import org.scalajs.linker.interface.{ESVersion, ModuleSplitStyle}

// zio-http 3.12.0 (via guara) pulls zio-json 1.x, while quill 4.8.6 and neotype-zio-json 0.3.36 are still on 0.7.x
ThisBuild / libraryDependencySchemes ++= Seq(
  "dev.zio" % "zio-json_3"      % VersionScheme.Always,
  "dev.zio" % "zio-json_sjs1_3" % VersionScheme.Always
)

lazy val commons = crossProject(JVMPlatform, JSPlatform)
  .crossType(CrossType.Full)
  .in(file("commons"))
  .settings(
    name := "morbid-commons",
    BuildHelper.stdSettings,
    libraryDependencies ++= Seq(
      "dev.zio" %%% "zio-json" % BuildHelper.ZioJsonVersion,
    )
  )
  .jvmSettings(
    libraryDependencies ++= Seq(
      "dev.zio"      %% "zio"             % BuildHelper.ZioVersion,
      "dev.zio"      %% "zio-optics"      % "0.2.2",
      "guara"        %% "guara-framework" % BuildHelper.GuaraVersion,
      "io.scalaland" %% "chimney"         % "1.3.0",
    )
  )
  .jsSettings(
    fork := false,
    libraryDependencies ++= Seq(
      "io.github.cquiroz" %%% "scala-java-time"      % "2.5.0",
      "io.github.cquiroz" %%% "scala-java-time-tzdb" % "2.5.0",
      "leandrocruz"       %%% "medulla-framework"    % BuildHelper.MedullaVersion changing(),
    )
  )

lazy val client = (project in file("client"))
  .settings(
    name := "morbid-client",
    BuildHelper.stdSettings,
    libraryDependencies := BuildHelper.clientDependencies
  )
  .dependsOn(commons.jvm)

lazy val adminApi = (project in file("admin-api"))
  .enablePlugins(JavaAppPackaging)
  .settings(
    name                            := "morbid-admin-api",
    BuildHelper.stdSettings,
    scalacOptions                   += "-Wconf:msg=match may not be exhaustive:e",
    Compile / run / mainClass       := Option("morbid.admin.api.AdminApiServer"),
    topLevelDirectory               := None,
    executableScriptName            := "run",
    Universal / packageName         := "package",
    libraryDependencies             := BuildHelper.adminApiDependencies
  )
  .dependsOn(commons.jvm, client)

lazy val legacy = (project in file("legacy"))
  .settings(
    name := "morbid-legacy-client",
    BuildHelper.stdSettings,
    libraryDependencies := BuildHelper.clientDependencies
  )
  .dependsOn(commons.jvm)

lazy val admin = project.in(file("admin"))
  .enablePlugins(ScalaJSPlugin)
  .dependsOn(commons.js)
  .settings(
    name                            := "morbid-admin",
    fork                            := false,
    BuildHelper.stdSettings,
    scalacOptions                   += "-Wconf:msg=match may not be exhaustive:e",
    scalaJSUseMainModuleInitializer := true,
    scalaJSLinkerConfig ~= {
      _ .withESFeatures(_.withESVersion(ESVersion.ES2018))
        .withModuleKind(ModuleKind.ESModule)
        .withSourceMap(true)
        .withModuleSplitStyle(
          ModuleSplitStyle.SmallModulesFor(List("morbid.admin"))
        )
    },
    libraryDependencies ++= Seq(
      "leandrocruz"       %%% "medulla-framework"     % BuildHelper.MedullaVersion changing(),
      "leandrocruz"       %%% "medulla-firebase"      % BuildHelper.MedullaVersion changing(),
      "io.github.cquiroz" %%% "scala-java-time"       % "2.5.0",
      "io.github.cquiroz" %%% "scala-java-time-tzdb"  % "2.5.0",
    )
  )

lazy val root = (project in file("server"))
  .dependsOn(commons.jvm, legacy)
  .enablePlugins(JavaAppPackaging)
  .settings(
    name                          := "morbid-server",
    BuildHelper.stdSettings,
    Compile / run / mainClass     := Option("morbid.MorbidServer"),
    topLevelDirectory             := None,
    executableScriptName          := "run",
    Universal / packageName       := "package",
    libraryDependencies           := BuildHelper.serverDependencies
  )
