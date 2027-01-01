package com.detectany.online;

import com.detectany.protocol.ObservationV4;
import java.io.*;
import java.nio.ByteBuffer;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static com.detectany.online.Upload.Buffer;

/** Reads only a frame just validated by SourceFrame.encode. Does not start a reader. */
final class Structure {
    private static final class Index {
        final Map<ByteBuffer,Integer> slots = new HashMap<>();
        final byte[] id = new byte[32];
        String suffix;
        private static final String SHA256 = "3ebe26fb2cf38a9b1d6ee7da330bc6cc5e2157ff71ea0184c5a1acbec344844e";

        private static String hex(byte[] bytes) {
            StringBuilder text=new StringBuilder(bytes.length*2);
            for(byte b:bytes) text.append(Character.forDigit((b&255)>>>4,16)).append(Character.forDigit(b&15,16));
            return text.toString();
        }

        Index() {
            InputStream stream=Structure.class.getResourceAsStream("/detectany-upload.fp");
            if (stream==null) return;
            MessageDigest digest=sha256();
            try(DataInputStream in=new DataInputStream(new DigestInputStream(stream,digest))) {
                in.readFully(id);
                int n=in.readUnsignedShort();
                if(n!=118) return;
                for(int i=0;i<n;i++) {
                    byte[] key=new byte[34];
                    in.readFully(key);
                    if (slots.put(ByteBuffer.wrap(key),i)!=null) return;
                }
                if(in.read()!=-1 || !SHA256.equals(hex(digest.digest()))) return;
                suffix="+c1-"+hex(id);
            } catch(IOException invalid) {
                suffix=null;
            }
        }
    }
    private static final class Holder { static final Index INDEX=new Index(); }
    private static int u16(ByteBuffer b) { return b.getShort()&65535; }
    private static void skip(ByteBuffer b) {
        int n=u16(b);
        b.position(b.position()+n);
    }
    private static String key(ByteBuffer b) {
        int n=u16(b), start=b.position();
        b.position(start+n);
        return new String(b.array(),start,n,UTF_8);
    }
    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch(NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    private static void ca(Upload work,ByteBuffer b,int count,Buffer out,Index index) {
        MessageDigest sha=sha256();
        for(int i=0;i<count;i++) {
            work.check();
            if(!key(b).equals("system:"+i)) { out.reset(); return; }
            int size=u16(b),start=b.position();
            sha.update(b.array(),start,size);
            ByteBuffer digest=ByteBuffer.allocate(34).putShort((short)size).put(sha.digest());
            digest.flip();
            Integer slot=index.slots.get(digest);
            if(slot==null) {
                out.u16(size);
                out.write(b.array(),start,size);
            } else out.u16(32768+slot);
            b.position(start+size);
        }
    }

    private static void number(Buffer out,long value) {
        while(value>=128) { out.write((int)value|128); value>>>=7; }
        out.write((int)value);
    }
    private static long address(String text,int start,int end) {
        if(end<=start || end-start>16 || (end-start>1 && text.charAt(start)=='0')) return -1;
        long value=0;
        for(int i=start;i<end;i++) {
            char c=text.charAt(i);
            int d=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;
            if(d<0) return -1;
            value=(value<<4)|d;
        }
        return value;
    }

    private static boolean lines(Upload work,Buffer out,String text,boolean region) {
        int pos=0, count=0, marker=out.size();
        out.u32(0);
        long previous=0;
        while(pos<text.length()) {
            if ((count&31)==0) work.check();
            int split=text.indexOf(':',pos);
            if(split<=pos || split-pos>5 || (split>pos+1 && text.charAt(pos)=='0')) return false;
            int n=0;
            for(int i=pos;i<split;i++) {
                int d=text.charAt(i)-'0';
                if(d<0||d>9) return false;
                n=n*10+d;
            }
            pos=split+1+n;
            if(n>16384 || pos>text.length() || ++count>(region?16384:16385)) return false;
            String line=text.substring(split+1,pos);
            if(n>0 && Character.isHighSurrogate(line.charAt(n-1))) return false;
            int x=line.indexOf(region?',':'-'), y=line.indexOf(region?',':' ',x+1);
            long a=address(line,0,x), b=address(line,x+1,y);
            if(a>=previous && b>a && ((a|b)&4095)==0) {
                number(out,(b-a)>>>12);
                number(out,(a-previous)>>>12);
                previous=b;
                line=line.substring(y);
            } else number(out,0);
            byte[] tail=line.getBytes(UTF_8);
            out.u16(tail.length);
            out.bytes(tail);
        }
        out.patchCount(marker,count);
        return count>0;
    }

    private static String kind(String key) {
        int at=key.indexOf(':');
        String k=at<0?"":key.substring(0,at);
        switch(k) {
            case "region": case "process0": case "process1": case "process2": return k;
            default: return "";
        }
    }
    private static void maps(Upload work,ByteBuffer b,int rows,Buffer out) {
        Set<String> seen=new HashSet<>();
        int i=0;
        while(i<rows) {
            work.check();
            int start=i;
            String group=kind(key(b.duplicate()));
            int tag=group.isEmpty()?0:group.equals("region")?1:2;
            if(tag!=0 && !seen.add(group)) { out.reset(); return; }
            int mark=out.size();
            out.write(tag);
            out.u16(0);
            Buffer payload=new Buffer(out.limit);
            try {
                while(i<rows) {
                    work.check();
                    int offset=b.position();
                    String name=key(b);
                    if(!kind(name).equals(group)) { b.position(offset); break; }
                    if(tag!=0 && !name.equals(group+":"+(i-start))) { out.reset(); return; }
                    int len=u16(b);
                    out.write(b.array(),offset,b.position()-offset);
                    payload.write(b.array(),b.position(),len);
                    b.position(b.position()+len);
                    i++;
                }
                out.patchRows(mark+1,i-start);
                if(tag==0) out.append(payload);
                else if(!lines(work,out,payload.text(),tag==1)) { out.reset(); return; }
            } finally { payload.wipe(); }
        }
    }

    static void encode(Upload work,byte[] raw,int tier,String header) {
        int limit=ObservationV4.limit(tier);
        Index index=header.contains("+c1-")?Holder.INDEX:null;
        boolean cert=index!=null && index.suffix!=null && header.endsWith(index.suffix);
        boolean maps=header.contains("+m1");
        if (!cert && !maps) return;
        ByteBuffer b=ByteBuffer.wrap(raw);
        // v6 prefix and ordered source states, then the tier flags, port, timing and v4 header.
        b.position(6+19);
        int flags=b.get()&255;
        b.position(b.position()+((flags&4)!=0?2:0)+(tier==3?((flags&8)!=0?9:1):0)+23);
        Buffer data=new Buffer(limit);
        int from=0, mode=0;
        try {
            for(int id=1;id<=12;id++) {
                work.check();
                int start=b.position();
                if(b.get()!=id) throw new IllegalArgumentException("field order");
                b.get();
                int rows=u16(b);
                ByteBuffer block=b.duplicate();
                for(int i=0;i<rows;i++) { skip(b); skip(b); }
                if(rows==0 || !(id==8 && cert || id==12 && maps)) continue;
                Buffer dst=new Buffer(limit);
                try {
                    dst.write(raw,start,4);
                    if(id==8) ca(work,block,rows,dst,index);
                    else maps(work,block,rows,dst);
                    if(dst.size()==0 || dst.size()+8+(id==8?32:0)>=b.position()-start) continue;
                    data.u32(start-from);
                    data.write(raw,from,start-from);
                    data.u32(dst.size());
                    data.append(dst);
                    from=b.position();
                    mode|=id==8?1:2;
                } finally { dst.wipe(); }
            }
            if(mode==0) return;
            data.write(raw,from,raw.length-from);
            byte[] plain=data.toByteArray();
            try { work.compress(plain,mode,cert?index.id:null); }
            finally { Arrays.fill(plain,(byte)0); }
        } finally { data.wipe(); }
    }
}
