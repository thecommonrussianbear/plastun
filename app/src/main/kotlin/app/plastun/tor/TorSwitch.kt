package app.plastun.tor

import app.plastun.core.SharedPolicy
import java.io.IOException

internal object TorSwitch {
    fun wins(ratio:Double)=ratio <= (100 - SharedPolicy.BRIDGE_PROMOTION_GAIN_PERCENT) / 100.0

    suspend fun promote(batches:List<List<Bridge>>, index:Int, candidate:Bridge,
                        apply:suspend (List<Bridge>)->Boolean):Pair<List<List<Bridge>>,Int>? {
        val chosen=listOf(candidate)
        if(index !in batches.indices || batches[index]==chosen || !apply(chosen))return null
        val before=batches.take(index).filterNot{it==chosen}
        val after=batches.drop(index).filterNot{it==chosen}
        return (before+listOf(chosen)+after) to before.size
    }

    suspend fun activate(selection:ExitPin,id:String,fallback:Boolean,
                         apply:suspend (String)->Boolean):Boolean {
        if(!apply(id))return false
        try {
            selection.save(id,fallback)
        } catch(e:IOException) {
            apply(selection.current)
            throw e
        }
        return true
    }
}
