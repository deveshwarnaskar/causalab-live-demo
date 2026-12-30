import json,sys
from fees import total
from inventory import remaining
x=json.load(sys.stdin)
print(json.dumps({"total":total(x["qty"],x["price"]),"stock":remaining(x["stock"],x["qty"])}))
