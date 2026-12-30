package app.plastun

import app.plastun.tor.*
import java.io.File
import kotlinx.coroutines.runBlocking

/** Only in debug builds. Exercise the service's switching code without a public relay. */
object SwitchChecks {
    @JvmStatic fun main(args:Array<String>) {
        val case=args.single()
        runBlocking {
            when(case) {
                "tor_bridge" -> bridge()
                "tor_exit" -> exit()
                else -> error("Unknown test")
            }
        }
        println("PASS $case")
    }

    private suspend fun bridge() {
        val old=Bridge("vanilla","192.0.2.1:443")
        val fast=Bridge("vanilla","192.0.2.2:443")
        val batches=listOf(listOf(fast),listOf(old))
        check(!TorSwitch.wins(0.751) && TorSwitch.wins(0.75))
        check(TorSwitch.promote(batches,1,old){error("Duplicate")}==null)
        check(TorSwitch.promote(batches,1,fast){false}==null)
        var active=batches[1]
        val (after,index)=checkNotNull(TorSwitch.promote(batches,1,fast){active=it;true})
        check(active==listOf(fast) && after[index]==active && after[index+1]==listOf(old))
        check(after.size==2)
    }

    private suspend fun exit() {
        val pin=ExitPin(File("."),"au",File("unused"),false)
        val old="A".repeat(40)
        val fast="B".repeat(40)
        pin.save(old)
        fun winner(ms:Long):String {
            val samples=listOf(ExitSample(old,100,List(3){100L}),ExitSample(fast,100,List(3){ms}))
            val ranked=ExitSample.rank(samples,pin.current).map{it.id}
            return pin.resolve(listOf(fast),ranked,true).ids.first()
        }
        check(winner(95)==old)
        check(pin.resolve(listOf(fast),null,true).ids.isEmpty())
        val id=winner(50)
        check(id==fast)
        check(!TorSwitch.activate(pin,id,false){false} && pin.current==old)
        var applied=""
        check(TorSwitch.activate(pin,id,false){applied=it;true})
        check(applied==fast && pin.current==fast)
    }
}
