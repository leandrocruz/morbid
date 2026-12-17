package morbid.client.okhttp

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import scala.concurrent.duration.FiniteDuration
import scala.concurrent.{ExecutionContext, Future, Promise}
import scala.util.Success

/**
 * Tokens resolved by morbid, reused for `ttl`. Concurrent requests for the same token and app share one call to morbid.
 * Failures (Left or a failed Future) are dropped as soon as they happen, so the next request asks morbid again.
 * Keys are sha-256 hashes, so raw tokens are not held as keys.
 *
 * When the cache grows past `maxSize`, expired entries are dropped; if that is not enough, everything is.
 */
private[okhttp] class TokenCache(
  ttl      : FiniteDuration,
  maxSize  : Int,
  nanoTime : () => Long = () => System.nanoTime()
)(implicit ec: ExecutionContext) {

  private type Result = Either[Throwable, Token]

  private case class Key  (hash: String, app: Option[String])
  private case class Entry(result: Future[Result], expiresAt: Long)

  private val entries = new ConcurrentHashMap[Key, Entry]()

  def size: Int = entries.size()

  def get(token: String, app: Option[String])(resolve: => Future[Result]): Future[Result] = {
    val key      = Key(TokenCache.sha256(token), app)
    val now      = nanoTime()
    val existing = entries.get(key)

    if (existing != null && existing.expiresAt - now > 0) existing.result
    else {
      val promise = Promise[Result]()
      val entry   = Entry(promise.future, now + ttl.toNanos)
      val won     = if (existing == null) entries.putIfAbsent(key, entry) == null else entries.replace(key, existing, entry)

      if (!won) get(token, app)(resolve) /* another request installed a fresh entry first: share it */
      else {
        evictIfFull(now)
        val call = try resolve catch { case e: Throwable => Future.successful(Left(e)) }
        promise.completeWith(call.recover { case e => Left(e) })
        promise.future.onComplete {
          case Success(Right(_)) => ()
          case _                 => entries.remove(key, entry)
        }
        promise.future
      }
    }
  }

  private def evictIfFull(now: Long): Unit = {
    if (entries.size() > maxSize) {
      val it = entries.entrySet().iterator()
      while (it.hasNext) {
        if (it.next().getValue.expiresAt - now <= 0) it.remove()
      }
      if (entries.size() > maxSize) entries.clear()
    }
  }
}

private[okhttp] object TokenCache {

  def sha256(value: String): String = {
    val digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8))
    digest.map(b => f"${b & 0xff}%02x").mkString
  }
}
