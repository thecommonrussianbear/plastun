// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from Igor Krauch's PacketWorker and NativePacketService (2026).
// Context bootstrap uses Shizuku-API (MIT), see assets/igareck/licenses.
package com.igareck.antidpi;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Looper;
import android.os.Process;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.util.*;
import java.util.zip.ZipFile;

/** USB-scoped worker. No root, exported Android component or remote command interface. */
public final class PlastunWorker {
    private static Context context() throws Exception {
        Looper.prepareMainLooper();
        Class<?> cls = Class.forName("android.app.ActivityThread");
        Object thread = cls.getMethod("systemMain").invoke(null);
        Context system = (Context)cls.getMethod("getSystemContext").invoke(thread);
        return system.createPackageContext(AppIdentity.PACKAGE_NAME, 0);
    }

    public static void main(String[] args) {
        try {
            if (Process.myUid()!=2000 || args.length!=1) throw new SecurityException();
            Context ctx=context();
            ApplicationInfo app=AppIdentity.resolve(ctx);
            Catalogue catalogue=Catalogue.fromApk(app.sourceDir);
            catalogue.get(args[0]);
            File work=Files.createTempDirectory(new File("/data/local/tmp").toPath(),"plastun-net-").toFile();
            TapSession tap=new TapSession(ctx);
            try {
                try(ZipFile apk=new ZipFile(app.sourceDir)) {
                    for(String name:new String[]{"zapret-lib.lua","zapret-antidpi.lua","igareck-actual-tls.lua"}) {
                        try(InputStream in=apk.getInputStream(apk.getEntry("assets/nfqws2/"+name))) {
                            byte[] data=Catalogue.bytes(in);
                            if(name.startsWith("igareck-") && !Catalogue.digest(data).equals(Catalogue.GUARD_SHA256)) throw new IOException("guard");
                            Files.write(new File(work,name).toPath(),data);
                        }
                    }
                }
                System.out.println("TAP starting");
                tap.open();
                BufferedReader commands=new BufferedReader(new InputStreamReader(System.in));
                String recipe=args[0];
                while(recipe!=null && recipe.matches("T[1-9][0-9]{0,2}")) {
                    recipe=run(app,work,tap,catalogue,recipe,commands);
                }
            } finally {
                tap.close();
                File[] files=work.listFiles();
                if(files!=null) for(File f:files) f.delete();
                work.delete();
                System.out.println("TAP closed");
            }
            System.exit(0);
        } catch(Throwable e) {
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static String run(ApplicationInfo app,File work,TapSession tap,Catalogue catalogue,String recipe,BufferedReader commands) throws Exception {
        String id=UUID.randomUUID().toString(),endpoint="plastun-tap-"+id;
        int port;
        try(ServerSocket local=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))) { port=local.getLocalPort(); }
        File exe=new File(app.nativeLibraryDir,"libnfqws2.so");
        try(LocalServerSocket server=new LocalServerSocket(endpoint)) {
            ProcessBuilder pb=new ProcessBuilder(PacketCommand.build(catalogue,exe.getAbsolutePath(),work,endpoint,recipe,id,port,false))
                .directory(work).redirectErrorStream(true);
            pb.environment().keySet().removeIf(k->k.startsWith("LUA_"));
            java.lang.Process child=pb.start();
            try {
                StructPollfd poll=new StructPollfd();
                poll.fd=server.getFileDescriptor();
                poll.events=(short)OsConstants.POLLIN;
                if(Os.poll(new StructPollfd[]{poll},8000)<=0) throw new IOException("engine startup timeout");
                try(LocalSocket peer=server.accept()) {
                    if(peer.getPeerCredentials().getUid()!=Process.myUid()) throw new SecurityException();
                    peer.setFileDescriptorsForSend(new FileDescriptor[]{tap.descriptor()});
                    peer.getOutputStream().write(tap.configuration());
                    peer.getOutputStream().flush();
                }
                Thread reader=new Thread(()->{
                    try(BufferedReader lines=new BufferedReader(new InputStreamReader(child.getInputStream()))) {
                        for(String line;(line=lines.readLine())!=null;) {
                            if(line.contains("[IGARECK_LISTEN_READY]")) publish(app,child,recipe,port);
                        }
                    } catch(IOException error){child.destroy();}
                });
                reader.setDaemon(true);
                reader.start();
                return commands.readLine();
            } finally {
                child.destroy();
                if(!child.waitFor(3,java.util.concurrent.TimeUnit.SECONDS)) child.destroyForcibly();
            }
        }
    }

    private static void publish(ApplicationInfo app,java.lang.Process child,String recipe,int port) throws IOException {
        LocalServerSocket status=new LocalServerSocket(AppIdentity.PACKAGE_NAME+".igareck");
        Thread reporter=new Thread(()->{
            try(LocalServerSocket s=status) {
                while(child.isAlive()) {
                    StructPollfd p=new StructPollfd();
                    p.fd=s.getFileDescriptor();
                    p.events=(short)OsConstants.POLLIN;
                    if(Os.poll(new StructPollfd[]{p},250)>0) try(LocalSocket c=s.accept()) {
                        if(c.getPeerCredentials().getUid()==app.uid && child.isAlive())
                            new DataOutputStream(c.getOutputStream()).writeInt(port);
                    }
                }
            } catch(Exception ignored){child.destroy();}
        });
        reporter.setDaemon(true);
        reporter.start();
        System.out.println("READY "+recipe+" "+port);
    }
}
