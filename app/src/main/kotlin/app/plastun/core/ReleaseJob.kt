package app.plastun.core
import android.app.*
import android.app.job.*
import android.content.*
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.util.Log
import app.plastun.BuildConfig
import app.plastun.R
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow

object ReleaseChecks {
    private const val ID=48291
    private const val CHANNEL="app_releases"
    private const val DAY=86_400_000L
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    private var started=false
    private var active: Deferred<Pair<String,String?>>?=null
    val offer=MutableStateFlow<Pair<String,String>?>(null)
    var visible=false
    fun start(activity: Activity) {
        if(started) return
        started=true
        val context=activity.applicationContext
        scope.launch {
            withContext(Dispatchers.IO) {
                runCatching {
                    val scheduler=context.getSystemService(JobScheduler::class.java)!!
                    if(scheduler.getPendingJob(ID)==null) {
                        val info=JobInfo.Builder(ID,ComponentName(context,ReleaseJob::class.java))
                            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPeriodic(DAY,DAY/24)
                            .setPersisted(true).build()
                        check(scheduler.schedule(info)==JobScheduler.RESULT_SUCCESS)
                    }
                }.onFailure { Log.w("Plastun","Cannot schedule version check",it) }
            }
            refresh(context)
        }
    }
    suspend fun refresh(context: Context) {
        val request=active ?: scope.async(Dispatchers.IO) {
            val paths = Paths(context)
            if(Options(paths).snapshot().strictPrivacy ||
                !context.getSharedPreferences("release-checks",Context.MODE_PRIVATE).getBoolean("enabled",true)) "" to null
            else AppUpdates.check(BuildConfig.VERSION_NAME, paths)
        }.also { active=it }
        try {
            val (message,url)=request.await()
            if(active!==request)return
            val manager=context.getSystemService(NotificationManager::class.java)!!
            offer.value=url?.let{message to it}
            if(url==null || visible) manager.cancel(ID)
            else if(Build.VERSION.SDK_INT<33 || context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)==PackageManager.PERMISSION_GRANTED){
                manager.createNotificationChannel(NotificationChannel(CHANNEL,"Обновления Plastun",NotificationManager.IMPORTANCE_DEFAULT))
                val open=PendingIntent.getActivity(context,ID,Intent(Intent.ACTION_VIEW,Uri.parse(url)),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
                manager.notify(ID,Notification.Builder(context,CHANNEL).setSmallIcon(R.drawable.ic_notification)
                    .setContentTitle("Обновление Plastun").setContentText("$message. Открыть релиз на GitHub")
                    .setContentIntent(open).setAutoCancel(true).build())
            }
        } catch(e: CancellationException){throw e}
        catch(e: Exception){Log.w("Plastun","Release check unavailable: ${updateError(e)}")}
        finally {if(active===request && request.isCompleted)active=null}
    }
}
class ReleaseJob: JobService() {
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main)
    private var task: Job?=null
    override fun onStartJob(params: JobParameters): Boolean {
        task=scope.launch {
            ReleaseChecks.refresh(applicationContext)
            ensureActive()
            jobFinished(params,false)
        }
        return true
    }
    override fun onStopJob(params: JobParameters): Boolean {task?.cancel();return true}
    override fun onDestroy(){scope.cancel();super.onDestroy()}
}
