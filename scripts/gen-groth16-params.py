import re,json,sys
sol,ver,root,bn=sys.argv[1:5]
c=dict(re.findall(r"uint256 constant (\w+) = (\d+);",open(sol).read()))
g=lambda n:c[n]
vk={"alpha":{"x":g("alphax"),"y":g("alphay")}}
for n in("beta","gamma","delta"):
    vk[n]={"x1":g(n+"x1"),"x2":g(n+"x2"),"y1":g(n+"y1"),"y2":g(n+"y2")}
vk["IC"]=[{"x":g(f"IC{i}x"),"y":g(f"IC{i}y")} for i in range(6)]
print(json.dumps({"version":ver,"control_root":root,"bn254_control_id":bn,"verification_key":vk},indent=4))
