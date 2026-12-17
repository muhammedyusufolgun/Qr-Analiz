package com.olgun.qrguvenlik;

import android.content.Context;
import android.content.SharedPreferences;
import org.json.*;
import java.text.SimpleDateFormat;
import java.util.*;

final class ReportStore {
    private static final String PREF="qr_reports", KEY="records";
    static final int MAX=500;
    static final String[] HEAD={"Tarih / saat","Kaynak","İçerik türü","Risk","Gösterge puanı","Hedef sunucu","Bulgular","Öneriler"};
    private final SharedPreferences prefs;
    ReportStore(Context c){prefs=c.getSharedPreferences(PREF,Context.MODE_PRIVATE);}
    static final class Row {
        final long time; final String source,type,risk,host,findings,recommendations; final int score;
        Row(long time,String source,String type,String risk,int score,String host,String findings,String recommendations){
            this.time=time;this.source=source;this.type=type;this.risk=risk;this.score=score;this.host=host;this.findings=findings;this.recommendations=recommendations;
        }
        String date(){return new SimpleDateFormat("dd.MM.yyyy HH:mm:ss",new Locale("tr","TR")).format(new Date(time));}
        String[] cells(){return new String[]{date(),source,type,risk,String.valueOf(score),host,findings,recommendations};}
        JSONObject json()throws JSONException{return new JSONObject().put("time",time).put("source",source).put("type",type).put("risk",risk).put("score",score).put("host",host).put("findings",findings).put("recommendations",recommendations);}
        static Row from(JSONObject j){return new Row(j.optLong("time"),j.optString("source"),j.optString("type"),j.optString("risk"),j.optInt("score"),j.optString("host"),j.optString("findings"),j.optString("recommendations"));}
    }
    List<Row> list(){
        List<Row> out=new ArrayList<>();
        try{JSONArray a=new JSONArray(prefs.getString(KEY,"[]"));for(int i=0;i<a.length();i++){JSONObject o=a.optJSONObject(i);if(o!=null)out.add(Row.from(o));}}catch(JSONException ignored){}
        return out;
    }
    void add(String source,RiskAnalyzer.Result r) {
        String safeHost=r.host.length()>253?r.host.substring(0,253):r.host;
        List<Row> rows=list();
        StringBuilder detail=new StringBuilder("Karar: "+r.decision()+"\n"+r.serious+" ciddi / "+r.caution+" dikkat göstergesi\n");for(Map.Entry<String,String> item:r.details.entrySet())detail.append(item.getKey()).append(": ").append(item.getValue()).append("\n");
        // Never persist the raw QR, passwords, tokens, paths, contact data, image or message.
        rows.add(0,new Row(System.currentTimeMillis(),source,r.type,r.label(),r.score,safeHost,detail.toString()+android.text.TextUtils.join("\n",r.findings),android.text.TextUtils.join("\n",r.recommendations)));
        JSONArray a=new JSONArray();
        try{for(int i=0;i<Math.min(MAX,rows.size());i++)a.put(rows.get(i).json());prefs.edit().putString(KEY,a.toString()).apply();}catch(JSONException ignored){}
    }
    void clear(){prefs.edit().remove(KEY).apply();}
}
