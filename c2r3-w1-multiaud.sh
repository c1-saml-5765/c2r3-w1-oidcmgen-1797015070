#!/usr/bin/env bash
# c2r3-w1-multiaud: obtain GitHub OIDC tokens for an AWS audience and a GCP
# Workload Identity Federation provider audience from the same job, decode the
# claims, and verify both RS256 signatures against GitHub's JWKS.
set -u
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]; then
  echo "::notice title=w1multiaud::NO_IDTOKEN_ENV repo=${GITHUB_REPOSITORY:-?} run=${GITHUB_RUN_ID:-?}"
  exit 1
fi
AWS_AUD="sts.amazonaws.com"
GCP_AUD="https://iam.googleapis.com/projects/000000000000/locations/global/workloadIdentityPools/c2r3-w1-pool/providers/c2r3-w1-provider"
get_tok() {
  curl -sS --get --data-urlencode "audience=$1" \
    -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
    "${ACTIONS_ID_TOKEN_REQUEST_URL}"
}
R1=$(get_tok "$AWS_AUD"); T1=$(printf '%s' "$R1" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("value",""))')
sleep 1
R2=$(get_tok "$GCP_AUD"); T2=$(printf '%s' "$R2" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("value",""))')
if [ -z "$T1" ] || [ -z "$T2" ]; then
  echo "::notice title=w1multiaud::NO_TOKEN t1=${#T1} t2=${#T2} gh_run=${GITHUB_RUN_ID:-?} r1=${R1:0:120} r2=${R2:0:120}"
  exit 1
fi
python3 - "$T1" "$T2" "$AWS_AUD" "$GCP_AUD" "${GITHUB_RUN_ID:-}" <<'PY'
import sys,base64,json,hashlib,urllib.request
t1,t2,a1,a2,gh_run=sys.argv[1:6]
def b64d(s):
    s=s.replace("-","+").replace("_","/"); s+="="*(-len(s)%4)
    return base64.b64decode(s)
jw=json.load(urllib.request.urlopen("https://token.actions.githubusercontent.com/.well-known/jwks",timeout=20))
def check(t,expect):
    parts=t.split(".")
    h=json.loads(b64d(parts[0])); p=json.loads(b64d(parts[1])); sig=b64d(parts[2])
    keys=["iss","aud","sub","repository","repository_id","repository_owner","repository_owner_id","enterprise","enterprise_id","actor","actor_id","ref","ref_type","ref_protected","environment","event_name"]
    out={k:p.get(k) for k in keys if k in p}
    ver="NO"
    try:
        k=[x for x in jw.get("keys",[]) if x.get("kid")==h.get("kid")][0]
        n=int.from_bytes(b64d(k["n"]),"big"); e=int.from_bytes(b64d(k["e"]),"big")
        klen=(n.bit_length()+7)//8
        em=pow(int.from_bytes(sig,"big"),e,n).to_bytes(klen,"big")
        di=bytes.fromhex("3031300d060960864801650304020105000420")+hashlib.sha256((parts[0]+"."+parts[1]).encode()).digest()
        want=b"\x00\x01"+b"\xff"*(klen-3-len(di))+b"\x00"+di
        ver="OK" if em==want else "BAD"
    except Exception as ex:
        ver="ERR:"+type(ex).__name__
    aud_ok = (p.get("aud")==expect)
    return out,ver,aud_ok
o1,v1,aok1=check(t1,a1); o2,v2,aok2=check(t2,a2)
print("::notice title=w1multiaud::aud1="+a1+" claims1="+json.dumps(o1,separators=(",",":"))+" sig1="+v1+" aud1_echo="+str(aok1))
print("::notice title=w1multiaud::aud2="+a2+" claims2="+json.dumps(o2,separators=(",",":"))+" sig2="+v2+" aud2_echo="+str(aok2))
print("::notice title=w1multiaud::summary aws_sig="+v1+" gcp_sig="+v2+" same_sub="+str(o1.get("sub")==o2.get("sub"))+" owner_id1="+str(o1.get("repository_owner_id"))+" owner_id2="+str(o2.get("repository_owner_id"))+" enterprise_id="+str(o1.get("enterprise_id"))+" gh_run="+gh_run)
PY
exit 1
