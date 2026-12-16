import hashlib, pathlib
C=[]
def case(name, got, want):
    ok=got==want; C.append(ok)
    digest=hashlib.sha256(f"{name}|{got}|{want}".encode()).hexdigest()
    print(f"case={name} result={got} expected={want} status={'PASS' if ok else 'FAIL'} sha256={digest}")
def base_fee(key_type_ok,signer_is_account,account_exists,password_spent):
    if key_type_ok and signer_is_account and account_exists and not password_spent:
        return 0
    return "standard"
case("fee-zero-armed-master",base_fee(True,True,True,False),0)
case("fee-password-spent-standard",base_fee(True,True,True,True),"standard")
case("fee-wrong-signer-standard",base_fee(True,False,True,False),"standard")
case("fee-unknown-key-type-standard",base_fee(False,True,True,False),"standard")
case("fee-missing-account-standard",base_fee(True,True,False,False),"standard")
def preflight(fix_enabled,regkey_present,regkey_is_account):
    if fix_enabled and regkey_present and regkey_is_account:
        return "temBAD_REGKEY"
    return "tesSUCCESS"
case("master-as-regular-key-rejected",preflight(True,True,True),"temBAD_REGKEY")
case("master-as-regular-key-fix-disabled",preflight(False,True,True),"tesSUCCESS")
case("distinct-regular-key-ok",preflight(True,True,False),"tesSUCCESS")
case("remove-regular-key-preflight-ok",preflight(True,False,False),"tesSUCCESS")
def do_apply(account_exists,minimum_fee,regkey_present,master_disabled,has_signers):
    if not account_exists: return "tefINTERNAL"
    spent = not minimum_fee
    if regkey_present:
        return f"tesSUCCESS:regular_key_set:password_spent={spent}"
    if master_disabled and not has_signers:
        return "tecNO_ALTERNATIVE_KEY"
    return f"tesSUCCESS:regular_key_removed:password_spent={spent}"
case("set-regular-key-ok",do_apply(True,True,True,False,False),"tesSUCCESS:regular_key_set:password_spent=False")
case("set-regular-key-below-min-fee-spends-password",do_apply(True,False,True,False,False),"tesSUCCESS:regular_key_set:password_spent=True")
case("remove-regular-key-master-enabled",do_apply(True,True,False,False,False),"tesSUCCESS:regular_key_removed:password_spent=False")
case("remove-regular-key-with-signers",do_apply(True,True,False,True,True),"tesSUCCESS:regular_key_removed:password_spent=False")
case("remove-regular-key-no-alternative",do_apply(True,True,False,True,False),"tecNO_ALTERNATIVE_KEY")
case("missing-account",do_apply(False,True,True,False,False),"tefINTERNAL")
case("account-deletion-account-gone",do_apply(False,True,False,False,False),"tefINTERNAL")
def affordable(balance,fee,n): return min(n,balance//fee) if fee else n
case("resource-exhaustion-1000-sets",affordable(100000,10,1000),1000)
case("resource-exhaustion-fee-bound",affordable(500,10,1000),50)
root=pathlib.Path(__file__).resolve().parents[1]
rec={}
for line in (root/"evidence/SHA256SUMS").read_text().splitlines():
    h,_,p=line.partition("  "); rec[p.strip()]=h
for name in ["report.md","README.md"]:
    h=hashlib.sha256((root/name).read_bytes()).hexdigest()
    case(f"manifest-{name}",h,rec.get(name,""))
tampered=hashlib.sha256((root/"report.md").read_bytes()+b"tamper").hexdigest()
case("manifest-tamper-detected",tampered!=rec.get("report.md"),True)
print(f"manifest-tamper recorded={rec.get('report.md')} actual={tampered}")
print(f"cases={len(C)} passed={sum(C)}")
print("harness=PASS" if all(C) else "harness=FAIL")
