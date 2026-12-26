#include <rlib/rnet.h>
#include "oomhook.h"

static const rchar http_get_request[] =
  "GET / HTTP/1.1\r\n"
  "Host: example.org\r\n"
  "Connection: keep-alive\r\n"
  "Upgrade-Insecure-Requests: 1\r\n"
  "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.76 Safari/537.36\r\n"
  "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\n"
  "Accept-Encoding: gzip, deflate, sdch\r\n"
  "Accept-Language: en-US,en;q=0.8,nb;q=0.6,sv;q=0.4,da;q=0.2\r\n"
  "\r\n";
static const rchar http_200_response[] =
  "HTTP/1.1 200 OK\r\n"
  "Cache-Control: max-age=604800\r\n"
  "Content-Type: text/html\r\n"
  "Date: Wed, 08 Feb 2017 10:27:29 GMT\r\n"
  "Etag: \"359670651+ident\"\r\n"
  "Expires: Wed, 15 Feb 2017 10:27:29 GMT\r\n"
  "Last-Modified: Fri, 09 Aug 2013 23:54:35 GMT\r\n"
  "Server: ECS (ewr/15BD)\r\n"
  "Vary: Accept-Encoding\r\n"
  "X-Cache: HIT\r\n"
  "Content-Length: 1270\r\n"
  "\r\n"
  "<!doctype html>\n"
  "<html>\n"
  "<head>\n"
  "    <title>Example Domain</title>\n"
  "\n"
  "    <meta charset=\"utf-8\" />\n"
  "    <meta http-equiv=\"Content-type\" content=\"text/html; charset=utf-8\" />\n"
  "    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n"
  "    <style type=\"text/css\">\n"
  "    body {\n"
  "        background-color: #f0f0f2;\n"
  "        margin: 0;\n"
  "        padding: 0;\n"
  "        font-family: \"Open Sans\", \"Helvetica Neue\", Helvetica, Arial, sans-serif;\n"
  "        \n"
  "    }\n"
  "    div {\n"
  "        width: 600px;\n"
  "        margin: 5em auto;\n"
  "        padding: 50px;\n"
  "        background-color: #fff;\n"
  "        border-radius: 1em;\n"
  "    }\n"
  "    a:link, a:visited {\n"
  "        color: #38488f;\n"
  "        text-decoration: none;\n"
  "    }\n"
  "    @media (max-width: 700px) {\n"
  "        body {\n"
  "            background-color: #fff;\n"
  "        }\n"
  "        div {\n"
  "            width: auto;\n"
  "            margin: 0 auto;\n"
  "            border-radius: 0;\n"
  "            padding: 1em;\n"
  "        }\n"
  "    }\n"
  "    </style>    \n"
  "</head>\n"
  "\n"
  "<body>\n"
  "<div>\n"
  "    <h1>Example Domain</h1>\n"
  "    <p>This domain is established to be used for illustrative examples in documents. You may use this\n"
  "    domain in examples without prior coordination or asking for permission.</p>\n"
  "    <p><a href=\"http://www.iana.org/domains/example\">More information...</a></p>\n"
  "</div>\n"
  "</body>\n"
  "</html>\n";

RTEST (rhttp, new_GET_request, RTEST_FAST)
{
  RHttpRequest * req;
  RHttpError err;
  rchar * tmp;

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://github.com/ieei/rlib", NULL, &err)), !=, NULL);
  r_assert_cmpint (r_http_request_get_method (req), ==, R_HTTP_METHOD_GET);
  r_assert_cmpstr ((tmp = r_http_request_get_header (req, "Host", 4)), ==, "github.com"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_http_request_get_header (req, "host", 4)), ==, "github.com"); r_free (tmp);

  r_http_request_unref (req);
}
RTEST_END;

static const struct {
  const rchar * uri, * host;
} r_test_http_hosts[] = {
  { "http://me@host:8080/", "host:8080" },
  { "https://[::1]:8443/x", "[::1]:8443" },
  { "https://[::1]/", "[::1]" },
  { "https://[fe80::1%25eth0]:8443/", "[fe80::1]:8443" },
  { "https://[fe80::1%25eth0]", "[fe80::1]" },
};

RTEST_LOOP (rhttp, request_host, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_hosts))
{
  RHttpRequest * req;
  rchar * host;

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          r_test_http_hosts[__i].uri, NULL, NULL)), !=, NULL);
  r_assert_cmpstr ((host = r_http_request_get_header (req, "Host", -1)), ==, r_test_http_hosts[__i].host);
  r_free (host);
  r_http_request_unref (req);
}
RTEST_END;

static const struct {
  RHttpMethod method;
  const rchar * uri, * line;
} r_test_http_request_lines[] = {
  { R_HTTP_METHOD_GET, "http://host/a%20b?c=d", "GET /a%20b?c=d HTTP/1.1\r\n" },
  { R_HTTP_METHOD_HEAD, "http://host/", "HEAD / HTTP/1.1\r\n" },
  { R_HTTP_METHOD_GET, "http://host", "GET / HTTP/1.1\r\n" },
  { R_HTTP_METHOD_GET, "http://host:80", "GET / HTTP/1.1\r\n" },
  { R_HTTP_METHOD_POST, "http://host?q=1", "POST /?q=1 HTTP/1.1\r\n" },
  { R_HTTP_METHOD_GET, "http://host/a?", "GET /a? HTTP/1.1\r\n" },
  /* The fragment is for the client alone */
  { R_HTTP_METHOD_GET, "http://host/a#b?c", "GET /a HTTP/1.1\r\n" },
  { R_HTTP_METHOD_GET, "http://host/a?b#c", "GET /a?b HTTP/1.1\r\n" },
  { R_HTTP_METHOD_GET, "http://host#b", "GET / HTTP/1.1\r\n" },
  /* Without a path it is for the whole server */
  { R_HTTP_METHOD_OPTIONS, "http://host:8001", "OPTIONS * HTTP/1.1\r\n" },
  { R_HTTP_METHOD_OPTIONS, "http://host#b", "OPTIONS * HTTP/1.1\r\n" },
  { R_HTTP_METHOD_OPTIONS, "http://host/", "OPTIONS / HTTP/1.1\r\n" },
  { R_HTTP_METHOD_OPTIONS, "http://host/a?b#c", "OPTIONS /a?b HTTP/1.1\r\n" },
  { R_HTTP_METHOD_OPTIONS, "http://host?b", "OPTIONS /?b HTTP/1.1\r\n" },
  /* The port is always there */
  { R_HTTP_METHOD_CONNECT, "http://host", "CONNECT host:80 HTTP/1.1\r\n" },
  { R_HTTP_METHOD_CONNECT, "HTTPS://me@host:/a?b", "CONNECT host:443 HTTP/1.1\r\n" },
  { R_HTTP_METHOD_CONNECT, "https://host:8443", "CONNECT host:8443 HTTP/1.1\r\n" },
  { R_HTTP_METHOD_CONNECT, "https://[::1]", "CONNECT [::1]:443 HTTP/1.1\r\n" },
  { R_HTTP_METHOD_CONNECT, "tcp://[fe80::1%25eth0]:22", "CONNECT [fe80::1]:22 HTTP/1.1\r\n" },
};

RTEST_LOOP (rhttp, request_line, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_request_lines))
{
  const rchar * line = r_test_http_request_lines[__i].line;
  RHttpRequest * req;
  RBuffer * buf;

  r_assert_cmpptr ((req = r_http_request_new (r_test_http_request_lines[__i].method,
          r_test_http_request_lines[__i].uri, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((buf = r_http_request_get_buffer (req)), !=, NULL);
  r_assert_cmpbufmem (buf, 0, r_strlen (line), ==, line, r_strlen (line));
  r_buffer_unref (buf);
  r_http_request_unref (req);
}
RTEST_END;

RTEST (rhttp, new_request_from_buffer, RTEST_FAST)
{
  RHttpRequest * req;
  RHttpError err;
  RBuffer * buf;
  RUri * uri;
  rchar * tmp;

  r_assert_cmpptr ((req = r_http_request_new_from_buffer (NULL, &err, NULL)), ==, NULL);
  r_assert_cmpint (err, ==, R_HTTP_INVAL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (http_get_request, sizeof (http_get_request) - 1)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new_from_buffer (buf, &err, NULL)), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpint (err, ==, R_HTTP_OK);

  r_assert_cmpint (r_http_request_get_method (req), ==, R_HTTP_METHOD_GET);
  r_assert_cmpptr ((uri = r_http_request_get_uri (req)), !=, NULL);
  r_assert_cmpstr ((tmp = r_uri_get_escaped (uri)), ==, "http://example.org/");
  r_free (tmp);
  r_uri_unref (uri);

  r_assert_cmpstr ((tmp = r_http_request_get_header (req, "Connection", -1)), ==, "keep-alive"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_http_request_get_header (req, "upgrade-insecure-requests", -1)), ==, "1"); r_free (tmp);
  r_assert_cmpptr (r_http_request_get_body_buffer (req), ==, NULL);

  r_http_request_unref (req);
}
RTEST_END;

static const struct {
  const rchar * request;
  RHttpError err;
} r_test_http_malformed_requests[] = {
  /* The request line */
  { "GET / HTTP/1.1\r\nHost: x\r\n", R_HTTP_BUF_TOO_SMALL },
  { "\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET /\r\nHost: x\r\nX: a b\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / \r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET  HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET /  HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET /a b HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET /a\rb HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET /\tHTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { " GET / HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "G:T / HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1 \r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.10\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / http/1.1\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  /* The header fields */
  { "GET / HTTP/1.1\r\nHost: x\r\nContent-Length : 3\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nContent-Length\t: 3\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nX: a\r\n Content-Length: 3\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nContent-Length:\r\n\t3\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\n Host: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nX: a\nContent-Length: 3\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nX: a\rContent-Length: 3\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nX: a\r\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nX\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\n: a\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x\r\nX(: a\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\n\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  /* More than a host, or more than one */
  { "GET / HTTP/1.1\r\nHost: x\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost:\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.0\r\nHost: x\r\nhost: y\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x/b?\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x?\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x#\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: y@x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x y\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x:80a\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: :80\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [::1\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [::1]x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: http://x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%3A80\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%2fb\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: y%40x\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%20y\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%00\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%7F\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%252F\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%zz\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%6g\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%6\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: x%\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [x.example]\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [ab.cd]\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [1::2::3]\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [127.0.0.1]\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [0000:0000:0000:0000:0000:0000:0000:0000:0000]\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: [ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.2550]\r\n\r\n", R_HTTP_DECODE_ERROR },
  { "GET / HTTP/1.1\r\nHost: []\r\n\r\n", R_HTTP_DECODE_ERROR },
  /* The target */
  { "GET a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET @y/a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET :80/a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET ?a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET * HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "OPTIONS ** HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET http:///a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET http://y@x/a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET ftp://x/a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET http://x%2Fb/a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET https://%00/ HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "GET http://[x.example]/a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "CONNECT y%3A1:80 HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  { "CONNECT /a HTTP/1.1\r\nHost: x\r\n\r\n", R_HTTP_INVALID_URI },
  /* No host */
  { "GET / HTTP/1.1\r\n\r\n", R_HTTP_MISSING_HOST },
  { "GET http://x/ HTTP/1.1\r\n\r\n", R_HTTP_MISSING_HOST },
  { "GET / HTTP/1.1\r\nHost:\r\n\r\n", R_HTTP_MISSING_HOST },
  { "GET / HTTP/1.1\r\nHost: \t\r\n\r\n", R_HTTP_MISSING_HOST },
  { "GET / HTTP/1.2\r\n\r\n", R_HTTP_MISSING_HOST },
  /* Another major version */
  { "GET / HTTP/2.0\r\nHost: x\r\n\r\n", R_HTTP_NOT_SUPPORTED },
  { "GET / HTTP/0.9\r\nHost: x\r\n\r\n", R_HTTP_NOT_SUPPORTED },
  { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", R_HTTP_NOT_SUPPORTED },
  { "GET / HTTP/2\r\nHost: x\r\n\r\n", R_HTTP_DECODE_ERROR },
};

RTEST_LOOP (rhttp, malformed_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_malformed_requests))
{
  const rchar * str = r_test_http_malformed_requests[__i].request;
  RHttpError err = R_HTTP_OK;
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr (r_http_request_new_from_buffer (buf, &err, NULL), ==, NULL);
  r_assert_cmpint (err, ==, r_test_http_malformed_requests[__i].err);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rhttp, nul_in_header_value, RTEST_FAST)
{
  static const rchar str[] = "GET / HTTP/1.1\r\nHost: x\r\nX: a\0b\r\n\r\n";
  RHttpError err = R_HTTP_OK;
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup (str, sizeof (str) - 1)), !=, NULL);
  r_assert_cmpptr (r_http_request_new_from_buffer (buf, &err, NULL), ==, NULL);
  r_assert_cmpint (err, ==, R_HTTP_DECODE_ERROR);
  r_buffer_unref (buf);
}
RTEST_END;

static const struct {
  const rchar * request;
  RHttpMethod method;
  const rchar * path;
} r_test_http_odd_requests[] = {
  { "\r\nGET /a HTTP/1.1\r\nHost: x\r\n\r\nrest", R_HTTP_METHOD_GET, "/a" },
  { "GET /a HTTP/1.1\nHost: x\r\n\r\nrest", R_HTTP_METHOD_GET, "/a" },
  { "POST /a HTTP/1.0\r\nHost:x\r\nX:\r\nY-1_a.~: \t: \r\n\r\nrest", R_HTTP_METHOD_POST, "/a" },
  { "GET /\xc3\xa6 HTTP/1.1\r\nHost: x\r\nX: \xc3\xa6\r\n\r\nrest", R_HTTP_METHOD_GET, "/\xc3\xa6" },
  { "G /a HTTP/1.1\r\nHost: x\r\n\r\nrest", R_HTTP_METHOD_UNKNOWN, "/a" },
  { "GETS /a HTTP/1.1\r\nHost: x\r\n\r\nrest", R_HTTP_METHOD_UNKNOWN, "/a" },
  { "get /a HTTP/1.1\r\nHost: x\r\n\r\nrest", R_HTTP_METHOD_UNKNOWN, "/a" },
};

/* Not what a client should send, but clear enough. */
RTEST_LOOP (rhttp, odd_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_odd_requests))
{
  const rchar * str = r_test_http_odd_requests[__i].request;
  RHttpRequest * req;
  RHttpError err;
  RBuffer * buf, * rest;
  RUri * uri;
  rchar * path;

  r_assert_cmpptr ((buf = r_buffer_new_dup (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new_from_buffer (buf, &err, &rest)), !=, NULL);
  r_assert_cmpint (err, ==, R_HTTP_OK);
  r_assert_cmpbufsstr (rest, 0, -1, ==, "rest");
  r_assert_cmpint (r_http_request_get_method (req), ==, r_test_http_odd_requests[__i].method);
  r_assert_cmpptr ((uri = r_http_request_get_uri (req)), !=, NULL);
  r_assert_cmpstr ((path = r_uri_get_path (uri)), ==, r_test_http_odd_requests[__i].path);

  r_free (path);
  r_uri_unref (uri);
  r_buffer_unref (rest);
  r_buffer_unref (buf);
  r_http_request_unref (req);
}
RTEST_END;

static const struct {
  const rchar * request;
  const rchar * uri;
} r_test_http_targets[] = {
  { "GET /a?b=c HTTP/1.1\r\nHost: x\r\n\r\n", "http://x/a?b=c" },
  { "GET //y/a HTTP/1.1\r\nHost: x:80\r\n\r\n", "http://x:80//y/a" },
  { "GET /http://y/ HTTP/1.1\r\nHost: x_1.example:\r\n\r\n", "http://x_1.example:/http://y/" },
  { "GET /a HTTP/1.1\r\nHost: [fe80::1]:8080\r\n\r\n", "http://[fe80::1]:8080/a" },
  { "GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "http://127.0.0.1/a" },
  { "GET /a HTTP/1.1\r\nHost: [::ffff:127.0.0.1]\r\n\r\n", "http://[::ffff:127.0.0.1]/a" },
  { "GET /a HTTP/1.1\r\nHost: [ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:1\r\n\r\n",
    "http://[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:1/a" },
  { "GET /a HTTP/1.1\r\nHost: x%2Dy%41%2e%7e:80\r\n\r\n", "http://x%2Dy%41%2e%7e:80/a" },
  { "GET /a HTTP/1.1\r\nHost: %C3%A6\r\n\r\n", "http://%C3%A6/a" },
  /* It has its own host */
  { "GET http://y:81/a?b=c HTTP/1.1\r\nHost: x\r\n\r\n", "http://y:81/a?b=c" },
  { "GET HTTPS://y?b HTTP/1.1\r\nHost: x\r\n\r\n", "HTTPS://y?b" },
  { "GET http://y/a HTTP/1.0\r\n\r\n", "http://y/a" },
  { "CONNECT y:443 HTTP/1.1\r\nHost: x\r\n\r\n", "http://y:443" },
  { "OPTIONS * HTTP/1.1\r\nHost: x:80\r\n\r\n", "http://x:80" },
  { "OPTIONS /a HTTP/1.1\r\nHost: x\r\n\r\n", "http://x/a" },
  /* There was no Host field before HTTP/1.1 */
  { "GET /a HTTP/1.0\r\n\r\n", "http:///a" },
  { "GET /a HTTP/1.0\r\nHost:\r\n\r\n", "http:///a" },
  { "GET /a HTTP/1.0\r\nHost: x\r\n\r\n", "http://x/a" },
};

RTEST_LOOP (rhttp, request_target, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_targets))
{
  const rchar * str = r_test_http_targets[__i].request;
  RHttpRequest * req;
  RBuffer * buf;
  RUri * uri;
  rchar * escaped;

  r_assert_cmpptr ((buf = r_buffer_new_dup (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new_from_buffer (buf, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((uri = r_http_request_get_uri (req)), !=, NULL);
  r_assert_cmpstr ((escaped = r_uri_get_escaped (uri)), ==, r_test_http_targets[__i].uri);

  r_free (escaped);
  r_uri_unref (uri);
  r_buffer_unref (buf);
  r_http_request_unref (req);
}
RTEST_END;

typedef struct {
  const rchar * version;
  const rchar * fields;
  RHttpBodyParseType type;
  rssize size;
} RTestHttpFraming;

static const RTestHttpFraming r_test_http_request_framing[] = {
  { "1.1", "", R_HTTP_BODY_PARSE_SIZED, 0 },
  { "1.0", "", R_HTTP_BODY_PARSE_SIZED, 0 },
  { "1.1", "Content-Length: 0\r\n", R_HTTP_BODY_PARSE_SIZED, 0 },
  { "1.1", "content-length:44 \t\r\n", R_HTTP_BODY_PARSE_SIZED, 44 },
  { "1.1", "Content-Length: 0044\r\n", R_HTTP_BODY_PARSE_SIZED, 44 },
  { "1.1", "Content-Length: 44\r\nContent-Length: 44\r\n", R_HTTP_BODY_PARSE_SIZED, 44 },
  { "1.1", "Content-Length: 44, 44 ,44\r\n", R_HTTP_BODY_PARSE_SIZED, 44 },
  { "1.1", "Content-Length: 44\r\nContent-Length: 0\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 0\r\nContent-Length: 44\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: x\r\nContent-Length: 44\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 44, 45\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 44, 45, 44\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 44,\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length:\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: -1\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: +44\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 0x2c\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 2c\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 44 0\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 44.0\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  /* The largest rint64, plus one, and what a ruint64 takes for 44. */
  { "1.1", "Content-Length: 9223372036854775808\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 18446744073709551660\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: chunked\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { "1.1", "transfer-encoding:\tCHUNKED\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { "1.1", "Transfer-Encoding: , chunked ,\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { "1.1", "Transfer-Encoding: gzip, chunked\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { "1.1", "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { "1.1", "Transfer-Encoding: gzip\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: identity\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: xchunked\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: chunkedx\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: \"chunked\"\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: chunked;q=1\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: chunked, gzip\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: chunked, chunked\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding:\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Transfer-Encoding: chunked\r\nContent-Length: 44\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.1", "Content-Length: 44\r\nTransfer-Encoding: chunked\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.0", "Transfer-Encoding: chunked\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { "1.2", "Transfer-Encoding: chunked\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
};

/* A body whose end isn't clear would be read as the next request. */
RTEST_LOOP (rhttp, request_framing, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_request_framing))
{
  const RTestHttpFraming * c = &r_test_http_request_framing[__i];
  RHttpBodyParseType type;
  RHttpRequest * req;
  RHttpError err;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf ("POST / HTTP/%s\r\nHost: x\r\n%s\r\n",
          c->version, c->fields)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new_from_buffer (buf, &err, NULL)), !=, NULL);
  r_buffer_unref (buf);

  r_assert_cmpint (r_http_request_calc_body_size (req, &type), ==, c->size);
  r_assert_cmpint (type, ==, c->type);
  r_assert_cmpint (r_http_request_calc_body_size (req, NULL), ==, c->size);
  r_assert_cmpint (r_http_request_get_body_parse_type (req), ==, c->type);

  r_http_request_unref (req);
}
RTEST_END;

static const struct {
  const rchar * line;
  RHttpStatus status;
  const rchar * phrase;
  RHttpError err;
} r_test_http_status_lines[] = {
  { "HTTP/1.1 200 OK\r\n", R_HTTP_STATUS_OK, "OK", R_HTTP_OK },
  { "HTTP/1.1 404 Not  Found \r\n", R_HTTP_STATUS_NOT_FOUND, "Not  Found ", R_HTTP_OK },
  { "HTTP/1.1 200 \r\n", R_HTTP_STATUS_OK, "", R_HTTP_OK },
  { "HTTP/1.1 200\r\n", R_HTTP_STATUS_OK, "", R_HTTP_OK },
  { "\r\nHTTP/1.1 200 OK\r\n", R_HTTP_STATUS_OK, "OK", R_HTTP_OK },
  { "HTTP/1.1 200 OK\n", R_HTTP_STATUS_OK, "OK", R_HTTP_OK },
  { "HTTP/1.1 100 Continue\r\n", R_HTTP_STATUS_CONTINUE, "Continue", R_HTTP_OK },
  { "HTTP/1.1 200 OK\n\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1 999 X\r\n", R_HTTP_STATUS_MAX, "X", R_HTTP_OK },
  { "HTTP/1.1 099 X\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1 1000 X\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1 20 X\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1 -20 X\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1 200OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1  200 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/1.1\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { " 200 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "\r\n\r\nHTTP/1.1 200 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP/2.0 200 OK\r\n", 0, NULL, R_HTTP_NOT_SUPPORTED },
  { "HTTP/2 200 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "HTTP 200 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "http/1.1 200 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
  { "SMTP/1.1 200 OK\r\n", 0, NULL, R_HTTP_DECODE_ERROR },
};

/* The header fields begin on the next line, whatever is missing in this one. */
RTEST_LOOP (rhttp, status_line, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_status_lines))
{
  RHttpResponse * res;
  RHttpError err;
  RBuffer * buf, * rest;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf ("%sContent-Length: 4\r\nX: a b\r\n\r\nrest",
          r_test_http_status_lines[__i].line)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  res = r_http_response_new_from_buffer (NULL, buf, &err, &rest);
  r_assert_cmpint (err, ==, r_test_http_status_lines[__i].err);
  if (err == R_HTTP_OK) {
    r_assert_cmpptr (res, !=, NULL);
    r_assert_cmpint (r_http_response_get_status (res), ==, r_test_http_status_lines[__i].status);
    r_assert_cmpstr ((str = r_http_response_get_phrase (res)), ==, r_test_http_status_lines[__i].phrase);
    r_free (str);
    r_assert_cmpint (r_http_response_calc_body_size (res, NULL), ==,
        r_test_http_status_lines[__i].status >= R_HTTP_STATUS_OK ? 4 : 0);
    r_assert_cmpbufsstr (rest, 0, -1, ==, "rest");
    r_buffer_unref (rest);
    r_http_response_unref (res);
  } else {
    r_assert_cmpptr (res, ==, NULL);
    r_assert_cmpptr (rest, ==, NULL);
  }
  r_buffer_unref (buf);
}
RTEST_END;

static const struct { int status; const rchar * phrase; } r_test_http_phrases[] = {
  { 100, "Continue" }, { 200, "OK" }, { 404, "Not Found" },
  { 421, "Misdirected Request" }, { 422, "Unprocessable Entity" }, { 505, "HTTP Version Not Supported" },
  /* Without one, up to the last of each class. */
  { 199, "" }, { 299, "" }, { 399, "" }, { 499, "" }, { 599, "" }, { 600, "" }, { 999, "" },
};

RTEST_LOOP (rhttp, default_phrase, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_phrases))
{
  RHttpResponse * res;
  rchar * str;

  r_assert_cmpptr ((res = r_http_response_new (NULL, (RHttpStatus) r_test_http_phrases[__i].status,
          NULL, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, r_test_http_phrases[__i].status);
  r_assert_cmpstr ((str = r_http_response_get_phrase (res)), ==, r_test_http_phrases[__i].phrase);
  r_free (str);
  r_http_response_unref (res);
}
RTEST_END;

static const struct {
  RHttpMethod method;
  const rchar * response;
  RHttpBodyParseType type;
  rssize size;
} r_test_http_response_framing[] = {
  { R_HTTP_METHOD_GET, "200 OK\r\n\r\n", R_HTTP_BODY_PARSE_CLOSE, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nContent-Length: 44\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 44 },
  { R_HTTP_METHOD_GET, "200 OK\r\nContent-Length: 44, 44\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 44 },
  { R_HTTP_METHOD_GET, "200 OK\r\nContent-Length: 44, 45\r\n\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nContent-Length: -44\r\n\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nContent-Length: abc\r\n\r\n", R_HTTP_BODY_PARSE_INVALID, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", R_HTTP_BODY_PARSE_CLOSE, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", R_HTTP_BODY_PARSE_CLOSE, -1 },
  { R_HTTP_METHOD_GET, "200 OK\r\nContent-Length: 44\r\nTransfer-Encoding: chunked\r\n\r\n",
    R_HTTP_BODY_PARSE_CHUNKED, -1 },
  { R_HTTP_METHOD_HEAD, "200 OK\r\nContent-Length: 44\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 0 },
  { R_HTTP_METHOD_HEAD, "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 0 },
  { R_HTTP_METHOD_GET, "103 Early Hints\r\nContent-Length: 44\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 0 },
  { R_HTTP_METHOD_GET, "204 No Content\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 0 },
  { R_HTTP_METHOD_GET, "304 Not Modified\r\nContent-Length: 44\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 0 },
  { R_HTTP_METHOD_CONNECT, "200 OK\r\nContent-Length: 44\r\n\r\n", R_HTTP_BODY_PARSE_TUNNEL, -1 },
  { R_HTTP_METHOD_CONNECT, "403 Forbidden\r\nContent-Length: 44\r\n\r\n", R_HTTP_BODY_PARSE_SIZED, 44 },
};

RTEST_LOOP (rhttp, response_framing, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_response_framing))
{
  RHttpBodyParseType type;
  RHttpRequest * req;
  RHttpResponse * res;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((req = r_http_request_new (r_test_http_response_framing[__i].method,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((str = r_strprintf ("HTTP/1.1 %s",
          r_test_http_response_framing[__i].response)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new_from_buffer (req, buf, NULL, NULL)), !=, NULL);
  r_buffer_unref (buf);

  r_assert_cmpint (r_http_response_calc_body_size (res, &type), ==, r_test_http_response_framing[__i].size);
  r_assert_cmpint (type, ==, r_test_http_response_framing[__i].type);
  r_assert_cmpint (r_http_response_get_body_parse_type (res), ==, r_test_http_response_framing[__i].type);

  r_http_response_unref (res);
  r_http_request_unref (req);
}
RTEST_END;

RTEST (rhttp, request_get_buffer, RTEST_FAST)
{
  RBuffer * orig, * buf;
  RHttpRequest * req;
  RHttpError err;

  r_assert_cmpptr ((orig = r_buffer_new_dup (http_get_request, sizeof (http_get_request) - 1)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new_from_buffer (orig, &err, NULL)), !=, NULL);
  r_assert_cmpint (err, ==, R_HTTP_OK);

  r_assert_cmpptr ((buf = r_http_request_get_buffer (req)), !=, NULL);
  r_assert_cmpbufsize (orig, 0, -1, ==, buf, 0, -1);

  r_buffer_unref (buf);
  r_buffer_unref (orig);
  r_http_request_unref (req);
}
RTEST_END;

RTEST (rhttp, body_buffer, RTEST_FAST)
{
  RHttpRequest * req;
  RBuffer * buf;

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://github.com/ieei/rlib", NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((buf = r_http_request_get_body_buffer (req)), ==, NULL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("foobar"))), !=, NULL);
  r_assert_cmpint (r_http_request_set_body_buffer (req, buf), ==, R_HTTP_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_http_request_get_buffer (req)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "GET /ieei/rlib HTTP/1.1\r\nHost: github.com\r\n\r\nfoobar");
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("\n1337"))), !=, NULL);
  r_assert_cmpint (r_http_request_set_body_buffer (req, buf), ==, R_HTTP_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_http_request_get_buffer (req)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "GET /ieei/rlib HTTP/1.1\r\nHost: github.com\r\n\r\n\n1337");
  r_buffer_unref (buf);

  r_assert_cmpint (r_http_request_set_body_buffer (req, NULL), ==, R_HTTP_OK);
  r_assert_cmpptr ((buf = r_http_request_get_buffer (req)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "GET /ieei/rlib HTTP/1.1\r\nHost: github.com\r\n\r\n");
  r_buffer_unref (buf);

  r_http_request_unref (req);
}
RTEST_END;

RTEST (rhttp, new_200_response, RTEST_FAST)
{
  RHttpResponse * res;
  RHttpError err;
  rchar * tmp;

  r_assert_cmpptr ((res = r_http_response_new (NULL,
          R_HTTP_STATUS_OK, "OK", NULL, &err)), !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpstr ((tmp = r_http_response_get_phrase (res)), ==, "OK"); r_free (tmp);

  r_http_response_unref (res);
}
RTEST_END;

RTEST (rhttp, new_response_from_buffer, RTEST_FAST)
{
  RHttpResponse * res;
  RHttpError err;
  RBuffer * buf, * next;
  rchar * tmp;

  r_assert_cmpptr ((res = r_http_response_new_from_buffer (NULL, NULL, &err, NULL)), ==, NULL);
  r_assert_cmpint (err, ==, R_HTTP_INVAL);
  r_assert_cmpptr ((buf = r_buffer_new_dup (http_200_response, 42)), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new_from_buffer (NULL, buf, &err, &next)), ==, NULL);
  r_buffer_unref (buf);
  r_assert_cmpint (err, ==, R_HTTP_BUF_TOO_SMALL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (http_200_response))), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new_from_buffer (NULL, buf, &err, &next)), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpptr (next, !=, NULL);

  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);

  r_assert_cmpstr ((tmp = r_http_response_get_header (res, "content-length", -1)), ==, "1270"); r_free (tmp);
  r_assert_cmpuint (r_http_response_calc_body_size (res, NULL), ==, 1270);
  r_assert_cmpuint (r_buffer_get_size (next), ==, 1270);
  r_assert_cmpint (r_http_response_set_body_buffer (res, next), ==, R_HTTP_OK);
  r_buffer_unref (next);

  r_http_response_unref (res);
}
RTEST_END;

RTEST (rhttp, response_get_buffer, RTEST_FAST)
{
  RBuffer * buf;
  RHttpResponse * res;
  static const rchar http_200_ok[] = "HTTP/1.1 200 OK\r\n\r\n";
  static const rchar http_404_not_found[] = "HTTP/1.1 404 Not Found\r\n\r\n";

  r_assert_cmpptr ((res = r_http_response_new (NULL,
          R_HTTP_STATUS_OK, "OK", NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpptr ((buf = r_http_request_get_buffer (res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, http_200_ok);
  r_buffer_unref (buf);
  r_http_response_unref (res);

  r_assert_cmpptr ((res = r_http_response_new (NULL,
          R_HTTP_STATUS_NOT_FOUND, NULL, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_NOT_FOUND);
  r_assert_cmpptr ((buf = r_http_request_get_buffer (res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, http_404_not_found);
  r_buffer_unref (buf);
  r_http_response_unref (res);
}
RTEST_END;

RTEST (rhttp, response_add_header, RTEST_FAST)
{
  RBuffer * buf;
  RHttpResponse * res;
  static const rchar expected[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 42\r\n"
    "\r\n";

  r_assert_cmpptr ((res = r_http_response_new (NULL,
          R_HTTP_STATUS_OK, "OK", NULL, NULL)), !=, NULL);
  r_http_response_add_header (res, "Content-Type", -1, "text/html", -1);
  r_http_response_add_header (res, "Content-Length", -1, "42", -1);

  r_assert_cmpptr ((buf = r_http_request_get_buffer (res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, expected);
  r_buffer_unref (buf);
  r_http_response_unref (res);
}
RTEST_END;

RTEST (rhttp, response_set_body_buffer_full, RTEST_FAST)
{
  RBuffer * buf;
  RHttpResponse * res;
  static const rchar body[] =
    "<html>\n"
    " <head><title>Test</title></head>\n"
    " <body></body>\n"
    "</html>\n";
  static const rchar expected[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 64\r\n"
    "\r\n"
    "<html>\n"
    " <head><title>Test</title></head>\n"
    " <body></body>\n"
    "</html>\n";

  r_assert_cmpptr ((res = r_http_response_new (NULL,
          R_HTTP_STATUS_OK, "OK", NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (body))), !=, NULL);
  r_assert_cmpint (r_http_response_set_body_buffer_full (res, buf,
        R_STR_WITH_SIZE_ARGS ("text/html"), TRUE), ==, R_HTTP_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_http_request_get_buffer (res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, expected);
  r_buffer_unref (buf);
  r_http_response_unref (res);
}
RTEST_END;

/* TODO: Add tests for various request->reponse patterns! */


static const rchar http_hdr_response[] =
  "HTTP/1.1 200 OK\r\n"
  "Content-Type: text/html\r\n"
  "Content-Length: 5\r\n"
  "Set-Cookie: a=1\r\n"
  "Set-Cookie: b=2\r\n"
  "Connection: keep-alive, Upgrade\r\n"
  "\r\n"
  "hello";

RTEST (rhttp, header_lookup_anchored, RTEST_FAST)
{
  RHttpResponse * res;
  RHttpError err;
  RBuffer * buf;
  rchar * tmp;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (http_hdr_response))), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new_from_buffer (NULL, buf, &err, NULL)), !=, NULL);
  r_buffer_unref (buf);

  /* Whole-name match (case-insensitive). */
  r_assert_cmpstr ((tmp = r_http_response_get_header (res, "Content-Type", -1)), ==, "text/html"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_http_response_get_header (res, "content-length", -1)), ==, "5"); r_free (tmp);
  r_assert (r_http_response_has_header (res, "Content-Length", -1));

  /* A field name that is only a suffix of another header must NOT match. */
  r_assert_cmpptr ((tmp = r_http_response_get_header (res, "Type", -1)), ==, NULL);
  r_assert_cmpptr ((tmp = r_http_response_get_header (res, "Length", -1)), ==, NULL);
  r_assert (!r_http_response_has_header (res, "Type", -1));
  r_assert (!r_http_response_has_header (res, "Length", -1));

  /* Value match within a comma list, case-insensitive. */
  r_assert (r_http_response_has_header_of_value (res, "Connection", -1, "keep-alive", -1));
  r_assert (r_http_response_has_header_of_value (res, "Connection", -1, "upgrade", -1));
  r_assert (!r_http_response_has_header_of_value (res, "Connection", -1, "close", -1));

  r_http_response_unref (res);
}
RTEST_END;

typedef struct {
  ruint count;
  ruint cookies;
  ruint stop_at;
} RTestHdrCtx;

static rboolean
r_test_hdr_count (rpointer data, const rchar * name, rsize nsize,
    const rchar * value, rsize vsize)
{
  RTestHdrCtx * ctx = data;
  (void) value; (void) vsize;

  ctx->count++;
  if (nsize == 10 && r_strncasecmp (name, "Set-Cookie", 10) == 0)
    ctx->cookies++;
  return ctx->stop_at == 0 || ctx->count < ctx->stop_at;
}

RTEST (rhttp, header_foreach, RTEST_FAST)
{
  RHttpResponse * res;
  RHttpError err;
  RBuffer * buf;
  RTestHdrCtx ctx = { 0, 0, 0 };

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (http_hdr_response))), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new_from_buffer (NULL, buf, &err, NULL)), !=, NULL);
  r_buffer_unref (buf);

  /* Enumerate all headers in order, including the repeated Set-Cookie. */
  r_http_response_foreach_header (res, r_test_hdr_count, &ctx);
  r_assert_cmpuint (ctx.count, ==, 5);
  r_assert_cmpuint (ctx.cookies, ==, 2);

  /* Returning FALSE stops the walk. */
  ctx.count = ctx.cookies = 0;
  ctx.stop_at = 2;
  r_http_response_foreach_header (res, r_test_hdr_count, &ctx);
  r_assert_cmpuint (ctx.count, ==, 2);

  r_http_response_unref (res);
}
RTEST_END;

static rboolean
r_test_hdr_count_named (rpointer data, const rchar * name, rsize nsize,
    const rchar * value, rsize vsize)
{
  ruint * matches = ((rpointer *) data)[0];
  const rchar * target = ((rpointer *) data)[1];
  (void) value; (void) vsize;
  if (nsize == r_strlen (target) && r_strncasecmp (name, target, nsize) == 0)
    (*matches)++;
  return TRUE;
}


static ruint
r_test_count_header (RHttpResponse * res, const rchar * field)
{
  ruint matches = 0;
  rpointer ctx[2];
  ctx[0] = &matches;
  ctx[1] = (rpointer) field;
  r_http_response_foreach_header (res, r_test_hdr_count_named, ctx);
  return matches;
}

RTEST (rhttp, header_set_remove, RTEST_FAST)
{
  RHttpResponse * res;
  rchar * tmp;

  r_assert_cmpptr ((res = r_http_response_new (NULL, R_HTTP_STATUS_OK,
          NULL, NULL, NULL)), !=, NULL);

  /* set replaces an existing header rather than duplicating it. */
  r_assert (r_http_response_add_header (res, "X-Test", -1, "one", -1));
  r_assert (r_http_response_set_header (res, "X-Test", -1, "two", -1));
  r_assert_cmpuint (r_test_count_header (res, "X-Test"), ==, 1);
  r_assert_cmpstr ((tmp = r_http_response_get_header (res, "X-Test", -1)), ==, "two");
  r_free (tmp);

  /* set on an absent header adds it. */
  r_assert (r_http_response_set_header (res, "X-New", -1, "v", -1));
  r_assert_cmpstr ((tmp = r_http_response_get_header (res, "X-New", -1)), ==, "v");
  r_free (tmp);

  /* remove drops every instance and reports whether anything was removed. */
  r_assert (r_http_response_add_header (res, "X-Dup", -1, "a", -1));
  r_assert (r_http_response_add_header (res, "X-Dup", -1, "b", -1));
  r_assert_cmpuint (r_test_count_header (res, "X-Dup"), ==, 2);
  r_assert (r_http_response_remove_header (res, "X-Dup", -1));
  r_assert_cmpuint (r_test_count_header (res, "X-Dup"), ==, 0);
  r_assert (!r_http_response_remove_header (res, "X-Dup", -1));

  /* the untouched headers survive. */
  r_assert_cmpuint (r_test_count_header (res, "X-Test"), ==, 1);
  r_assert_cmpuint (r_test_count_header (res, "X-New"), ==, 1);

  r_http_response_unref (res);
}
RTEST_END;

RTEST (rhttp, set_body_no_duplicate_content_length, RTEST_FAST)
{
  RHttpResponse * res;
  RBuffer * b1, * b2;
  rchar * tmp;

  r_assert_cmpptr ((res = r_http_response_new (NULL, R_HTTP_STATUS_OK,
          NULL, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((b1 = r_buffer_new_dup ("ab", 2)), !=, NULL);
  r_assert_cmpptr ((b2 = r_buffer_new_dup ("xyz", 3)), !=, NULL);

  /* Re-setting the body must overwrite Content-Length, not add a second. */
  r_http_response_set_body_buffer_full (res, b1, "text/plain", -1, TRUE);
  r_http_response_set_body_buffer_full (res, b2, "text/plain", -1, TRUE);

  r_assert_cmpuint (r_test_count_header (res, "Content-Length"), ==, 1);
  r_assert_cmpuint (r_test_count_header (res, "Content-Type"), ==, 1);
  r_assert_cmpstr ((tmp = r_http_response_get_header (res, "Content-Length", -1)), ==, "3");
  r_free (tmp);

  r_buffer_unref (b1);
  r_buffer_unref (b2);
  r_http_response_unref (res);
}
RTEST_END;

RTEST (rhttp, chunked_decode, RTEST_FAST)
{
  RBuffer * buf, * out;
  rsize consumed = 0;
  static const rchar chunked[] =
      "4\r\nWiki\r\n"
      "5\r\npedia\r\n"
      "E\r\n in\r\n\r\nchunks.\r\n"
      "0\r\n\r\n";

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (chunked))), !=, NULL);
  r_assert_cmpint (r_http_chunked_decode (buf, &out, &consumed), ==, R_HTTP_OK);
  r_assert_cmpptr (out, !=, NULL);
  r_assert_cmpbufsstr (out, 0, -1, ==, "Wikipedia in\r\n\r\nchunks.");
  /* No trailing bytes: the whole buffer was consumed. */
  r_assert_cmpuint (consumed, ==, sizeof (chunked) - 1);
  r_buffer_unref (out);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rhttp, chunked_decode_trailing_bytes, RTEST_FAST)
{
  RBuffer * buf, * out;
  rsize consumed = 0;
  /* A complete chunked body immediately followed by the next message. */
  static const rchar chunked[] = "3\r\nabc\r\n0\r\n\r\nGET / HTTP/1.1\r\n";

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (chunked))), !=, NULL);
  r_assert_cmpint (r_http_chunked_decode (buf, &out, &consumed), ==, R_HTTP_OK);
  r_assert_cmpbufsstr (out, 0, -1, ==, "abc");
  /* consumed stops at the terminating chunk; the rest is the next message. */
  r_assert_cmpuint (consumed, ==, r_strlen ("3\r\nabc\r\n0\r\n\r\n"));
  r_buffer_unref (out);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rhttp, chunked_decode_chunk_ext_and_trailer, RTEST_FAST)
{
  RBuffer * buf, * out;
  static const rchar chunked[] =
      "5;name=value\r\nhello\r\n"
      "0\r\n"
      "X-Trailer: foo\r\n"
      "\r\n";

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (chunked))), !=, NULL);
  r_assert_cmpint (r_http_chunked_decode (buf, &out, NULL), ==, R_HTTP_OK);
  r_assert_cmpbufsstr (out, 0, -1, ==, "hello");
  r_buffer_unref (out);
  r_buffer_unref (buf);
}
RTEST_END;

/* With the CRLF after the chunk, the size is more than 64 bits hold. */
RTEST (rhttp, chunked_decode_size_wraps, RTEST_FAST)
{
  static const rchar * const chunked[] = {
    "fffffffffffffffe\r\n0\r\n\r\n",
    "ffffffffffffffff\r\n0\r\n\r\n",
    "3\r\nabc\r\nfffffffffffffffe\r\n0\r\n\r\n",
  };
  RBuffer * buf, * out;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (chunked); i++) {
    r_assert_cmpptr ((buf = r_buffer_new_dup (chunked[i], r_strlen (chunked[i]))), !=, NULL);
    r_assert_cmpint (r_http_chunked_decode (buf, &out, NULL), ==, R_HTTP_BUF_TOO_SMALL);
    r_assert_cmpptr (out, ==, NULL);
    r_buffer_unref (buf);
  }
}
RTEST_END;

RTEST (rhttp, chunked_decode_incomplete, RTEST_FAST)
{
  RBuffer * buf, * out;

  /* Size line not yet terminated. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("4"))), !=, NULL);
  r_assert_cmpint (r_http_chunked_decode (buf, &out, NULL), ==, R_HTTP_BUF_TOO_SMALL);
  r_assert_cmpptr (out, ==, NULL);
  r_buffer_unref (buf);

  /* Chunk data shorter than the announced size. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("4\r\nWi"))), !=, NULL);
  r_assert_cmpint (r_http_chunked_decode (buf, &out, NULL), ==, R_HTTP_BUF_TOO_SMALL);
  r_assert_cmpptr (out, ==, NULL);
  r_buffer_unref (buf);

  /* Last chunk seen but trailer block not terminated. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("4\r\nWiki\r\n0\r\n"))), !=, NULL);
  r_assert_cmpint (r_http_chunked_decode (buf, &out, NULL), ==, R_HTTP_BUF_TOO_SMALL);
  r_assert_cmpptr (out, ==, NULL);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rhttp, chunked_decode_malformed, RTEST_FAST)
{
  RBuffer * buf, * out;

  static const rchar * const sizes[] = {
    "zz\r\n", "\r\n", "-0\r\n\r\n", "+0\r\n\r\n", " 0\r\n\r\n", "0x0\r\n\r\n",
    "\r\n1\r\n\r\n0\r\n\r\n", "3g\r\nabc\r\n0\r\n\r\n", "3\rabc\r\n0\r\n\r\n",
    ";x\r\n\r\n", "10000000000000000\r\n\r\n",
    /* Where the line ends isn't the same for all */
    "0;\n\r\n\r\n", "0;\r\r\n\r\n", "0\r\nX: y\n\r\n\r\n", "0\r\nX: y\r\r\n\r\n",
    "0\r\nX\r\n\r\n", "0\r\n: y\r\n\r\n",
  };
  rsize i;

  /* A chunk size that isn't one, and nothing else but digits. */
  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_assert_cmpptr ((buf = r_buffer_new_dup (sizes[i], r_strlen (sizes[i]))), !=, NULL);
    r_assert_cmpint (r_http_chunked_decode (buf, &out, NULL), ==, R_HTTP_DECODE_ERROR);
    r_assert_cmpptr (out, ==, NULL);
    r_buffer_unref (buf);
  }

  /* Chunk data not followed by CRLF. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("4\r\nWikiXX0\r\n\r\n"))), !=, NULL);
  r_assert_cmpint (r_http_chunked_decode (buf, &out, NULL), ==, R_HTTP_DECODE_ERROR);
  r_assert_cmpptr (out, ==, NULL);
  r_buffer_unref (buf);
}
RTEST_END;

static rboolean
r_test_response_blob_keepalive (const rchar * blob)
{
  RHttpResponse * res;
  RBuffer * buf;
  rboolean ret;

  r_assert_cmpptr ((buf = r_buffer_new_dup (blob, r_strlen (blob))), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new_from_buffer (NULL, buf, NULL, NULL)), !=, NULL);
  ret = r_http_response_is_keepalive (res);
  r_http_response_unref (res);
  r_buffer_unref (buf);
  return ret;
}

RTEST (rhttp, msg_is_keepalive, RTEST_FAST)
{
  RHttpRequest * req, * reqclose, * reqka;

  /* Response side (version is the first start-line field). */
  /* HTTP/1.1 is persistent by default. */
  r_assert (r_test_response_blob_keepalive (
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
  /* A later version of HTTP/1 is taken for that. */
  r_assert (r_test_response_blob_keepalive (
        "HTTP/1.2 200 OK\r\nContent-Length: 0\r\n\r\n"));
  r_assert (r_test_response_blob_keepalive (
        "HTTP/1.9 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"));
  /* Explicit keep-alive persists. */
  r_assert (r_test_response_blob_keepalive (
        "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"));
  /* Explicit close wins. */
  r_assert (!r_test_response_blob_keepalive (
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"));
  /* HTTP/1.0 is not persistent by default. */
  r_assert (!r_test_response_blob_keepalive (
        "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"));
  /* HTTP/1.0 with explicit keep-alive persists. */
  r_assert (r_test_response_blob_keepalive (
        "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"));
  /* Chunked persists, but not if the length is there too or with HTTP/1.0. */
  r_assert (r_test_response_blob_keepalive (
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"));
  r_assert (!r_test_response_blob_keepalive (
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n"
        "Connection: keep-alive\r\n\r\n"));
  r_assert (!r_test_response_blob_keepalive (
        "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"));

  /* Request side (version is the third start-line field). */
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((reqclose = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_request_add_header (reqclose, "Connection", -1, "close", -1));
  r_assert_cmpptr ((reqka = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_request_add_header (reqka, "Connection", -1, "keep-alive", -1));

  r_assert (r_http_request_is_keepalive (req));        /* HTTP/1.1 default */
  r_assert (!r_http_request_is_keepalive (reqclose));
  r_assert (r_http_request_is_keepalive (reqka));

  r_http_request_unref (req);
  r_http_request_unref (reqclose);
  r_http_request_unref (reqka);
}
RTEST_END;

static RBuffer *
r_test_http_request_build (void)
{
  RHttpRequest * req;
  RBuffer * ret = NULL, * body;

  if ((req = r_http_request_new (R_HTTP_METHOD_PUT, "http://example.org:8080/a?b", NULL, NULL)) == NULL)
    return NULL;
  if ((body = r_buffer_new_dup ("body", 4)) != NULL) {
    if (r_http_request_add_header (req, "Content-Length", -1, "1", -1) &&
        r_http_request_add_header (req, "X", -1, "y", -1) &&
        r_http_request_set_header (req, "Content-Length", -1, "4", -1) &&
        r_http_request_set_body_buffer (req, body) == R_HTTP_OK)
      ret = r_http_request_get_buffer (req);
    r_buffer_unref (body);
  }
  r_http_request_unref (req);
  return ret;
}

static RBuffer *
r_test_http_response_build (void)
{
  RHttpResponse * res;
  RBuffer * ret = NULL, * body;

  if ((res = r_http_response_new (NULL, R_HTTP_STATUS_OK, NULL, NULL, NULL)) == NULL)
    return NULL;
  if ((body = r_buffer_new_dup ("body", 4)) != NULL) {
    if (r_http_response_set_body_buffer_full (res, body, "text/plain", -1, TRUE) == R_HTTP_OK)
      ret = r_http_response_get_buffer (res);
    r_buffer_unref (body);
  }
  r_http_response_unref (res);
  return ret;
}

static RBuffer *
r_test_http_request_split (void)
{
  static const rchar in[] = "GET /a HTTP/1.1\r\nHost: x\r\n\r\nrest";
  RHttpRequest * req;
  RBuffer * buf, * rest = NULL, * ret = NULL;

  if ((buf = r_buffer_new_dup (in, sizeof (in) - 1)) == NULL)
    return NULL;
  if ((req = r_http_request_new_from_buffer (buf, NULL, &rest)) != NULL) {
    r_assert_cmpptr (rest, !=, NULL);
    r_assert_cmpbufsstr (rest, 0, -1, ==, "rest");
    ret = r_http_request_get_buffer (req);
    r_http_request_unref (req);
  }
  if (rest != NULL)
    r_buffer_unref (rest);
  r_buffer_unref (buf);
  return ret;
}

static RBuffer *
r_test_http_response_split (void)
{
  static const rchar in[] = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nrest";
  RHttpResponse * res;
  RBuffer * buf, * rest = NULL, * ret = NULL;

  if ((buf = r_buffer_new_dup (in, sizeof (in) - 1)) == NULL)
    return NULL;
  if ((res = r_http_response_new_from_buffer (NULL, buf, NULL, &rest)) != NULL) {
    r_assert_cmpptr (rest, !=, NULL);
    r_assert_cmpbufsstr (rest, 0, -1, ==, "rest");
    ret = r_http_response_get_buffer (res);
    r_http_response_unref (res);
  }
  if (rest != NULL)
    r_buffer_unref (rest);
  r_buffer_unref (buf);
  return ret;
}

/* The body has as many parts as there is room for in a buffer. */
static RBuffer *
r_test_http_response_parts (void)
{
  RHttpResponse * res;
  RBuffer * body, * part, * ret = NULL;
  rboolean ok;
  rsize i;

  if ((body = r_buffer_new ()) == NULL)
    return NULL;
  for (ok = TRUE, i = 0; ok && i < 32; i++) {
    if ((ok = (part = r_buffer_new_dup ("x", 1)) != NULL)) {
      ok = r_buffer_append_mem_from_buffer (body, part);
      r_buffer_unref (part);
    }
  }
  if (ok && (res = r_http_response_new (NULL, R_HTTP_STATUS_OK, NULL, NULL, NULL)) != NULL) {
    r_assert_cmpuint (r_buffer_mem_count (body), ==, 32);
    r_assert_cmpint (r_http_response_set_body_buffer (res, body), ==, R_HTTP_OK);
    ret = r_http_response_get_buffer (res);
    r_http_response_unref (res);
  }
  r_buffer_unref (body);
  return ret;
}

static const struct {
  RBuffer * (*func) (void);
  const rchar * expect;
} r_test_http_oom[] = {
  { r_test_http_request_build, "PUT /a?b HTTP/1.1\r\nHost: example.org:8080\r\nX: y\r\nContent-Length: 4\r\n\r\nbody" },
  { r_test_http_response_build, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbody" },
  { r_test_http_request_split, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n" },
  { r_test_http_response_split, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n" },
  { r_test_http_response_parts, "HTTP/1.1 200 OK\r\n\r\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" },
};
static const ruint r_test_http_oom_max[] = { 1, RUINT_MAX };

/* A message is all there or there is none, whether memory is short for once or for good. */
RTEST_LOOP (rhttp, out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_oom) * R_N_ELEMENTS (r_test_http_oom_max))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_http_oom_max);
  RBuffer * buf;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = r_test_http_oom_max[__i % R_N_ELEMENTS (r_test_http_oom_max)];
  do {
    r_test_oom_arm (n++);
    buf = r_test_http_oom[idx].func ();
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpptr (buf, !=, NULL);
    if (buf != NULL) {
      r_assert_cmpbufmem (buf, 0, -1, ==, r_test_http_oom[idx].expect, r_strlen (r_test_http_oom[idx].expect));
      r_buffer_unref (buf);
    }
  } while (failed > 0);
  r_test_oom_uninstall ();
}
RTEST_END;

RTEST (rhttp, request_new_invalid, RTEST_FAST)
{
  RHttpError err = R_HTTP_OK;

  r_assert_cmpptr (r_http_request_new (R_HTTP_METHOD_UNKNOWN, "http://example.org/", NULL, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_HTTP_INVAL);

  /* There is nowhere to connect to */
  r_assert_cmpptr (r_http_request_new (R_HTTP_METHOD_CONNECT, "tcp://example.org", NULL, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_HTTP_INVALID_URI);
  err = R_HTTP_OK;
  r_assert_cmpptr (r_http_request_new (R_HTTP_METHOD_CONNECT, "https://:443", NULL, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_HTTP_INVALID_URI);
  err = R_HTTP_OK;
  r_assert_cmpptr (r_http_request_new (R_HTTP_METHOD_CONNECT, "https://example.org:65536", NULL, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_HTTP_INVALID_URI);
}
RTEST_END;
