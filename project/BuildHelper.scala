import sbt._
import sbt.Keys._

object BuildHelper {

  val ScalaVersion        = "3.9.0"
  val ZioVersion          = "2.1.27" //same as guara
  val ZioJsonVersion      = "1.1.3"  //same as guara
  val MedullaVersion      = "v0.0.1-SNAPSHOT"
  val GuaraVersion        = "v1.5.0" // modern endpoint dsl + UEF for admin-api
  val NeotypeVersion      = "0.3.36"
  val JsonWebTokenVersion = "0.13.0"

  lazy val dependencies = new {
    val betterFiles     = "com.github.pathikrit" %% "better-files"      % "3.9.2"
    val commonsCodec    = "commons-codec"        %  "commons-codec"     % "1.23.0"
    val commonsLang     = "org.apache.commons"   %  "commons-lang3"     % "3.22.0"
    val chimney         = "io.scalaland"         %% "chimney"           % "1.3.0"
    val firebase        = "com.google.firebase"  %  "firebase-admin"    % "9.6.0"
    val guara           = "guara"                %% "guara-framework"   % GuaraVersion
    val jjwtApi         = "io.jsonwebtoken"      % "jjwt-api"           % JsonWebTokenVersion
    val jjwtImpl        = "io.jsonwebtoken"      % "jjwt-impl"          % JsonWebTokenVersion
    val jjwtJackson     = "io.jsonwebtoken"      % "jjwt-jackson"       % JsonWebTokenVersion
    val quillZio        = "io.getquill"          %% "quill-zio"         % "4.8.6"
    val quillZioJdbc    = "io.getquill"          %% "quill-jdbc-zio"    % "4.8.6"
    val postgresql      = "org.postgresql"       %  "postgresql"        % "42.7.15"
    val scalaCsv        = "com.github.tototoshi" %% "scala-csv"         % "2.0.0"
    val zioOptics       = "dev.zio"              %% "zio-optics"        % "0.2.2"
    val zio             = "dev.zio"              %% "zio"               % ZioVersion
    val zioJson         = "dev.zio"              %% "zio-json"          % ZioJsonVersion
    val zioCache        = "dev.zio"              %% "zio-cache"         % "0.2.5"
    val zioTest         = "dev.zio"              %% "zio-test"          % ZioVersion % Test
    val zioTestSbt      = "dev.zio"              %% "zio-test-sbt"      % ZioVersion % Test
    val zioTestMagnolia = "dev.zio"              %% "zio-test-magnolia" % ZioVersion % Test
  }

  lazy val commonsDependencies = Seq(
    dependencies.zio,
    dependencies.zioJson,
    dependencies.zioOptics,
    dependencies.guara,
    dependencies.chimney
  )

  lazy val clientDependencies = Seq(
    dependencies.zio,
    dependencies.zioJson,
    dependencies.zioCache,
    dependencies.jjwtApi,
    dependencies.jjwtImpl,
    dependencies.jjwtJackson,
    dependencies.zioTest,
    dependencies.zioTestSbt,
  )

  lazy val adminApiDependencies = Seq(
    "guara"                %% "guara-framework"    % GuaraVersion   ,
    "io.github.kitlangton" %% "neotype"            % NeotypeVersion ,
    "io.github.kitlangton" %% "neotype-zio-json"   % NeotypeVersion ,
    "io.github.kitlangton" %% "neotype-zio-schema" % NeotypeVersion ,
    dependencies.zio,
    dependencies.zioJson,
    dependencies.jjwtApi,
    dependencies.jjwtImpl,
    dependencies.jjwtJackson,
    dependencies.chimney,
    dependencies.commonsCodec,
    dependencies.zioTest,
    dependencies.zioTestSbt,
  )

  lazy val allDependencies = Seq(
    dependencies.betterFiles,
    dependencies.commonsCodec,
    dependencies.guara,
    dependencies.jjwtApi,
    dependencies.jjwtImpl,
    dependencies.jjwtJackson,
    dependencies.chimney,
    dependencies.firebase,
    dependencies.quillZio,
    dependencies.quillZioJdbc,
    dependencies.zioOptics,
    dependencies.postgresql,
    dependencies.zioTestSbt,
    dependencies.zioTestMagnolia,
  )

  lazy val serverDependencies = allDependencies ++ Seq(dependencies.commonsLang)

  def commonSettings(scalaVersion: String) = CrossVersion.partialVersion(scalaVersion) match {
    case Some((3, _))                  => Seq.empty
    case Some((2, 12)) | Some((2, 13)) => Seq("-Ywarn-unused:params")
    case _                             => Seq.empty
  }

  def stdSettings = Seq(
    ThisBuild / fork                         := true,
    ThisBuild / scalaVersion                 := ScalaVersion,
    ThisBuild / scalacOptions                := commonSettings(scalaVersion.value),
    ThisBuild / organization                 := "morbid",
    ThisBuild / version                      := "v4.0.0-SNAPSHOT",
    ThisBuild / doc / sources                := Seq.empty,
    ThisBuild / packageDoc / publishArtifact := false,
    ThisBuild / resolvers                    += Resolver.mavenLocal,
    ThisBuild / testFrameworks               += new TestFramework("zio.test.sbt.ZTestFramework")
  )
}
