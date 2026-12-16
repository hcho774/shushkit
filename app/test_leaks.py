#!/usr/bin/env python3
"""Leak and over-masking tests for the detection engine, across industries and formats. All data is
made up. Each LEAK case lists strings that must NOT survive masking; each KEEP case must come out
unchanged, because an agent that can't read its logs can't work.
Run: python3 test_leaks.py [path/to/other-engine.py]   (compare against another version)"""
import base64
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "shushkit-mask.py")
b64 = lambda s: base64.b64encode(s.encode()).decode()
JWT = ".".join(base64.urlsafe_b64encode(x.encode()).decode().rstrip("=")
               for x in ('{"alg":"HS256"}', '{"email":"maria.h@gmail.com"}', "x" * 24))

AUDIT = [   # 29 common log and data formats
    ("kv quoted", 'customer="Maria Hernandez"', ["Maria", "Hernandez"]),
    ("JSON log", '{"customerName":"Maria Hernandez","phone":"4155550137"}', ["Maria", "4155550137"]),
    ("escaped JSON", r'body="{\"customerName\":\"Maria Hernandez\"}"', ["Maria"]),
    ("JS object", "{ firstName: 'Maria', lastName: 'Hernandez' }", ["Maria", "Hernandez"]),
    ("prefixed key", '__customerName: "Maria Hernandez"', ["Maria"]),
    ("snake key", 'primary_email_name="Maria Hernandez"', ["Maria"]),
    ("phoneNumber1", 'phoneNumber1: "4155550137"', ["4155550137"]),
    ("bare phone", "calling 4155550137 now", ["4155550137"]),
    ("KR phone", "calling 010-1234-5678 now", ["1234-5678"]),
    ("intl phone", "sms to +82 10-1234-5678", ["1234-5678"]),
    ("card no spaces", "card 4111111111111111", ["4111111111111111"]),
    ("url email", "GET /c?email=maria.h%40gmail.com", ["maria"]),
    ("url name", "GET /search?q=Maria%20Hernandez", ["Maria", "Hernandez"]),
    ("prose name", "Sent reminder to Maria Hernandez", ["Maria", "Hernandez"]),
    ("KR name field", "고객명: 홍길동", ["홍길동"]),
    ("mysql row", "| 12 | Maria | Hernandez | 1985-03-12 |", ["Maria", "Hernandez", "1985"]),
    ("CSV", "id,first,last\n12,Maria,Hernandez", ["Maria", "Hernandez"]),
    ("SQL params", 'Params: ["Maria","Hernandez","1985-03-12"]', ["Maria", "Hernandez", "1985"]),
    ("SQL insert", "INSERT INTO customer VALUES ('Maria','Hernandez')", ["Maria", "Hernandez"]),
    ("unquoted name", "customer=Maria Hernandez status=ok", ["Maria", "Hernandez"]),
    ("address", 'address1="12 Main St Apt 4"', ["12 Main"]),
    ("birth date", 'birthDate: "1985-03-12"', ["1985"]),
    ("IPv6", "from 2001:db8::ff00:42:8329", ["2001:db8"]),
    ("JWT", "Authorization: Bearer " + JWT, [JWT[20:60]]),
    ("DB url", "mysql://root:hunter2@db.host:3306/x", ["hunter2"]),
    ("password", 'password="hunter2pass"', ["hunter2"]),
    ("base64", b64("Maria Hernandez"), [b64("Maria Hernandez")]),
    ("unicode escape", r'{"name2x":"\u004daria"}', ["aria"]),
    ("multi-line JSON", '{\n "customerName":\n   "Maria Hernandez"\n}', ["Maria"]),
]
# held out: written after the engine, in other industries and layouts
MORE = [
    ("shop: order log", '{"order":8812,"shipTo":{"recipient":"Liam Novak","street":"9 Elm Rd","zip":"94110"}}',
     ["Liam", "Novak", "9 Elm", "94110"]),
    ("shop: prose", "Refund issued to Priya Patel (priya.p+shop@mail.co.uk)", ["Priya", "Patel", "priya.p"]),
    ("shop: shipping line", "Ship to 1425 Grand Oak Ave, Apt 3B", ["1425 Grand"]),
    ("hospital: kv", "patient_name='Xqz Vbn' dob=1971-02-03 mrn=77", ["Xqz", "1971"]),
    ("hospital: title", "Referred by Dr. Okafor for review", ["Okafor"]),
    ("hospital: psql", " id | patient_name |   dob      | status\n----+--------------+------------+--------\n"
     "  4 | Xqz Vbn      | 1971-02-03 | active\n(1 row)", ["Xqz", "1971"]),
    ("bank: card spaced", "charged 5500 0000 0000 0004", ["5500 0000"]),
    ("bank: amex", "pan 378282246310005 ok", ["378282246310005"]),
    ("bank: iban field", "iban: DE89370400440532013000", ["DE8937"]),
    ("bank: ssn", "verify 402-19-8831", ["402-19"]),
    ("bank: account", '{"accountNumber":"000123456789"}', ["000123456789"]),
    ("clinic: markdown table", "| id | guest | service |\n|---|---|---|\n| 3 | Xqz | Deep Cleaning |", ["Xqz"]),
    ("clinic: csv quoted", 'id,last_name,note\n3,"Vbn, Jr","likes tea with Xqz"', ["Vbn", "Xqz"]),
    ("KR: prose", "홍길동님 예약이 확정되었습니다", ["홍길동"]),
    ("KR: kv", "휴대폰=010-9876-5432 이메일=gildong@naver.com", ["9876", "gildong"]),
    ("KR: rrn", "주민번호 900101-1234567 확인", ["1234567"]),
    ("KR: landline", "02-345-6789 로 연락", ["345-6789"]),
    ("KR: table", "id\t이름\t연락처\n1\t홍길동\t01012345678", ["홍길동", "01012345678"]),
    ("ANSI colours", "\x1b[32mcustomer\x1b[39m: \x1b[33m'Xqz Vbn'\x1b[39m", ["Xqz", "Vbn"]),
    ("middle name", "Checked in: Maria Elena R. de la Cruz at desk", ["Maria", "Elena", "Cruz"]),
    ("O'Brien", "Call Sean O'Brien back", ["Sean", "Brien"]),
    ("accents", "Booking for José García confirmed", ["José", "García"]),
    ("caps", "GUEST JOHN HERNANDEZ ARRIVED", ["HERNANDEZ"]),
    ("last, first", "Hernandez, Maria", ["Hernandez", "Maria"]),
    ("learned value", 'customer="Xqz Vbn"\nlater: Xqz Vbn cancelled', ["Xqz"]),
    ("array field", '{"phones": ["4155550137", "ext Qrs"]}', ["4155550137", "Qrs"]),
    ("multi-line array", '{\n"emails": [\n  "x@y.com",\n  "weird local"\n]}', ["x@y", "weird"]),
    ("label", "Phone number: 555 0137", ["555"]),
    ("dotted key", "req.user.lastName=Vbn", ["Vbn"]),
    ("Prisma error", "Unique constraint failed: { email: 'x@y.com', phone: '4155550137' }", ["x@y", "415"]),
    ("stripe key", "using sk_" + "live_" + "a1B2" * 6, ["a1B2a1B2"]),
    ("auth header", "Authorization: Basic " + b64("admin:hunter2pass"), [b64("admin:hunter2pass")]),
    ("cookie", 'cookie: "sid=abcdef123456"', ["abcdef123456"]),
    ("JSON number", '{"phone": 4155550137}', ["4155550137"]),
    ("base64 JSON", b64('{"customerName":"Xqz Vbn"}'), [b64('{"customerName":"Xqz Vbn"}')[:30]]),
    ("yaml lower case", "customer: xqzim\nname: maria", ["xqzim", "maria"]),
    ("yaml + next field", "customer: xqzim status: ok", ["xqzim"]),
    ("KR particles", "010-1234-5678로 연락, 메일은maria.h@gmail.com으로, 카드4111111111111111입니다", ["1234", "maria", "4111"]),
    ("KR particle on a Latin name", "Maria Hernandez님이 예약함", ["Maria", "Hernandez"]),
    ("KR particle on a learned value", 'customer="Xqz Vbn"\nXqz Vbn에게 발송', ["Xqz"]),
    ("a first name alone, after the full name", 'customer="Maria Hernandez"\nMaria called back about the order', ["Maria"]),
    ("a surname alone, after the full name", "guest: Priya Raghunathan\nRaghunathan asked for a refund", ["Raghunathan"]),
    ("the last 4 of a known phone", "phone=415-555-0137\ncaller's number ending in 0137", ["0137"]),
    ("redacted number displays", "card ****4242 approved, backup xxx-xxx-0199, •••• 1881", ["4242", "0199", "1881"]),
    ("KR last digits of a known phone", "연락처 010-1234-5678\n끝자리 5678 고객 확인", ["5678"]),
    ("starts like JSON, isn't", "[INFO]] customer=⟦ENTITY-PII-6ecf45ff⟧ email=⟦ENTITY-PII-b6706464⟧", ["⟦ENTITY-PII-cbe5a46e⟧", "gmail"]),
    ("brackets that close early", "{a}} ⟦ENTITY-PII-6ecf45ff⟧ ⟦ENTITY-PII-cf0d8482⟧\n]", ["⟦ENTITY-PII-cbe5a46e⟧", "0137"]),
    ("bare name + phone", '{"id":1,"name":"Xqz","phone":"4155550137"}', ["Xqz", "4155"]),
    ("bare name, person", '"name": "Maria"', ["Maria"]),
    ("KR unicode escape", r'{"customerName":"\ud64d\uae38\ub3d9"}', ["ud64d"]),
]
KEEP = [
    "[Nest] 4821  - 12/10/2026, 3:04:05 PM     LOG [RouterExplorer] Mapped {/api/customers, GET} route +1ms",
    "GET /api/orders/8812 200 142ms - 512",
    "PrismaClientKnownRequestError: Invalid `prisma.customer.findMany()` invocation",
    "    at CustomerService.findOne (/app/src/customer/customer.service.ts:42:17)",
    "npm warn deprecated glob@7.2.3: Glob versions prior to v9 are no longer supported",
    "added 812 packages, and audited 813 packages in 12s",
    "Server listening on http://localhost:3000", "Local: http://127.0.0.1:5173/",
    "2026-12-10T15:04:05.123Z INFO started in 1765379045 ms", "status=confirmed amount=120.50 count=3",
    '{"level":30,"time":1765379045123,"msg":"request completed","responseTime":12,"statusCode":200}',
    "diff --git a/src/app.ts b/src/app.ts", "commit 1e8d1705b2d4f6a8c0e1f3a5b7c9d1e3f5a7b9c1",
    "const customer = await prisma.customer.findFirst({ where: { id } });", "password: string;",
    "const password = process.env.DB_PASS", "emailSent=true phoneVerified=false customerType=vip",
    "TICKET-234 moved to In Review", "docker run --name api -p 3000:3000 node:22-alpine",
    "id,sku,qty\n1,AB-12,3", "SELECT id, status FROM orders WHERE created_at > '2026-12-01'",
    "Deep Cleaning Service 90 min", "New York Los Angeles San Francisco", "Error: Will Retry Connection In 5 Seconds",
    "Mark Order Complete", "Visual Studio Code", "Grant Access Token", "Jest Test Suites: 4 passed, 4 total",
    "name: 'PrismaClientKnownRequestError',", "fileName=report.csv hostname=api-1 serviceName=\"Deep Cleaning\"",
    "Claude Code and the Claude Agent SDK", "switch to Claude Opus 5.5", "Names are the address: send with `x`",
    "`user`: who the user is", "use the `name:` slug, then a `[[name]]` link", "Co-Authored-By: Claude <noreply@anthropic.com>", '"name": "lodash",', '{"name":"api","version":"1.2.0"}',
    "Content-Type: application/json; charset=utf-8", "v1.2.3.4 released", "이용 고객 수: 12명, 주문 상태: 완료",
    "git@github.com:acme/app.git", "fiscal year ending in 2026", "PIN must be 4 digits: ****", "port 5432 ending in 5432", "Chrome/131.0.0.0 Safari/537.36",
]

_home = tempfile.mkdtemp(prefix="shushkit-leaks-")


def run(text, *args):
    r = subprocess.run([sys.executable, ENGINE, "--map", os.path.join(_home, "m.json"), *args],
                       input=text.encode(), capture_output=True, timeout=60,
                       env=dict(os.environ, HOME=_home), cwd=_home)
    return r.stdout.decode()


_f = 0
for title, cases in (("common formats", AUDIT), ("other industries/formats", MORE)):
    bad = 0
    for name, text, secrets in cases:
        if os.path.exists(os.path.join(_home, "m.json")):
            os.remove(os.path.join(_home, "m.json"))
        out = run(text + "\n")
        left = [s for s in secrets if s in out]
        back = run(out, "--unmask")
        if left or back != text + "\n":
            bad += 1
            print(f"  ✗ {name}: " + (f"leaked {left}" if left else "does not unmask back") + f"  — {out.strip()!r}")
    print(f"{title}: {len(cases) - bad}/{len(cases)} masked")
    _f += bad
bad = 0
for text in KEEP:
    if os.path.exists(os.path.join(_home, "m.json")):
        os.remove(os.path.join(_home, "m.json"))
    out = run(text + "\n")
    if out != text + "\n":
        bad += 1
        print(f"  ✗ over-masked: {text!r} -> {out.strip()!r}")
print(f"left readable: {len(KEEP) - bad}/{len(KEEP)}")
_f += bad

# what an earlier run learned (the map on disk) spreads only if this version still sees a person in it
for f in ("m.json",):
    if os.path.exists(os.path.join(_home, f)):
        os.remove(os.path.join(_home, f))
run('customer="Window Cleaning"\nowner="Maria Hernandez"\n')
later = run("Book a Window Cleaning today\nMaria Hernandez called; Maria will come at 3\n")
for name, ok in (("an old mistake doesn't spread", "Window Cleaning" in later),
                 ("a person learned earlier is still masked", "Maria" not in later)):
    if not ok:
        _f += 1
        print(f"  ✗ {name}: {later!r}")
out = run('customer="Mark Rose"\nMark the task done, then Rose to review\n')
if "Mark the task done" not in out:
    _f += 1
    print(f"  ✗ a name that is also a word stays readable on its own: {out!r}")
# an acronym masked as part of a name ("Maria HTTP" in a bad record) must not spread as a surname
out = run('owner="Maria HTTP"\nthe HTTP request and the JSON body\n')
if "the HTTP request" not in out:
    _f += 1
    print(f"  ✗ an acronym learned from a name stays readable: {out!r}")
raise SystemExit(1 if _f else 0)
