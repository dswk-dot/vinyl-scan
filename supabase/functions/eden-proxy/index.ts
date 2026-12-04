import "jsr:@supabase/functions-js/edge-runtime.d.ts";
// Relais vers Eden AI (repli si le navigateur ne peut pas l'appeler directement). verify_jwt = true.
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, apikey, content-type, x-eden-key, x-client-info","Access-Control-Allow-Methods":"POST, OPTIONS"};
const json=(s:number,m:string)=>new Response(JSON.stringify({error:{message:m}}),{status:s,headers:{...cors,"content-type":"application/json"}});
Deno.serve(async(req:Request)=>{
  if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
  if(req.method!=="POST")return json(405,"Méthode non autorisée");
  const key=req.headers.get("x-eden-key");if(!key)return json(400,"Clé Eden AI manquante");
  const body=await req.text();if(body.length>3_000_000)return json(413,"Requête trop volumineuse");
  try{const r=await fetch("https://api.edenai.run/v3/chat/completions",{method:"POST",headers:{"content-type":"application/json",Authorization:"Bearer "+key},body});
    return new Response(await r.text(),{status:r.status,headers:{...cors,"content-type":"application/json"}});
  }catch(_e){return json(502,"Eden AI injoignable");}
});
