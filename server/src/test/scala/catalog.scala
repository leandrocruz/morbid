package morbid

import morbid.accounts.{codeProblem, domainProblem, nameProblem}
import morbid.types.*
import zio.test.*

/** Validação de aplicação, tenant, provedor e grupo. */
object CatalogSpec extends ZIOSpecDefault {

  override def spec = suite("CatalogSpec")(
    test("name: blank or bigger than the column is refused") {
      assertTrue(
        nameProblem("Grupo Ação", 64).isEmpty,
        nameProblem("x" * 64    , 64).isEmpty,
        nameProblem("x" * 65    , 64).contains(InvalidField.name(64)),
        nameProblem("  "        , 64).contains(InvalidField.name(64)),
      )
    },
    test("code: chars are checked only for new records") {
      assertTrue(
        codeProblem("saml.empresa-1_a", 128, isNew = true ).isEmpty,
        codeProblem("a b"             , 16 , isNew = true ).contains(InvalidField.CodeChars),
        codeProblem("a b"             , 16 , isNew = false).isEmpty,
        codeProblem(""                , 16 , isNew = false).contains(InvalidField.code(16)),
        codeProblem("x" * 17          , 16 , isNew = true ).contains(InvalidField.code(16)),
      )
    },
    test("domain") {
      assertTrue(
        Seq("oystr.com.br", "dogma.legal", "a-b.co").forall(d => domainProblem(Domain.of(d)).isEmpty),
        Seq("", "oystr", "nao e dominio", "@oystr.com.br", "oystr.com.", "a..b").forall(d => domainProblem(Domain.of(d)).contains(InvalidField.Domain)),
      )
    },
  )
}
